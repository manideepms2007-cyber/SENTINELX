import { useState } from 'react';
import { AlertTriangle, Bot, CheckCircle2, Download, RefreshCw } from 'lucide-react';
import { PREVIEW_SAMPLE_FINDINGS, type SampleFindingItem } from '../../data/platformCatalog';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface FindingsViewProps {
  globalSearch: string;
  onTriggerRetestWorkflow: () => void;
}

export function FindingsView({
  globalSearch,
  onTriggerRetestWorkflow,
}: FindingsViewProps) {
  const [showSamplePreview, setShowSamplePreview] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [items, setItems] = useState<SampleFindingItem[]>(PREVIEW_SAMPLE_FINDINGS);
  const [selectedId, setSelectedId] = useState(PREVIEW_SAMPLE_FINDINGS[0].id);

  const visibleFindings = (showSamplePreview ? items : []).filter((item) => {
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

  const activeFinding =
    visibleFindings.find((f) => f.id === selectedId) ?? visibleFindings[0] ?? null;

  function markStatus(status: SampleFindingItem['status']) {
    if (!activeFinding) return;
    setItems((prev) => prev.map((f) => (f.id === activeFinding.id ? { ...f, status } : f)));
  }

  function exportPreviewJson() {
    const blob = new Blob([JSON.stringify(visibleFindings, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sentinelx-findings-preview.json';
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Findings &amp; Vulnerability Workbench
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Inspect vulnerability details, sanitized request/response evidence, AI remediation
            notes, and launch verification retests.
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
            {showSamplePreview ? 'Hide Sample Reference Data' : 'Preview Sample Findings UI'}
          </button>
          {visibleFindings.length > 0 && (
            <button
              type="button"
              onClick={exportPreviewJson}
              className="inline-flex items-center gap-1 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1]"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          )}
        </div>
      </div>

      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
        <div>
          <p className="font-semibold">Honest Backend Telemetry State (Phase 3.5)</p>
          <p className="mt-0.5 text-[11px] text-amber-200/80">
            Live vulnerability findings are persisted in PostgreSQL &amp; MongoDB when active QA and
            Security Scanners execute in Phases 4–7. Toggle <strong>Preview Sample Findings UI</strong>{' '}
            above to inspect the Finding Detail, Evidence Vault, and AI Remediation Assistant interface
            using explicitly labeled reference fixtures.
          </p>
        </div>
      </div>

      {!showSamplePreview ? (
        <EmptyState
          title="0 persisted findings in workspace store"
          description="No DAST/SAST/AI findings have been emitted yet during Phase 3.5 control-plane validation. Toggle Preview Sample Findings UI to explore the remediation workbench."
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title={`Reference Sample Findings (${visibleFindings.length})`}
            subtitle="Demo Reference Fixtures · Not live scanner telemetry"
            className="lg:col-span-5"
            actions={
              <select
                aria-label="Filter findings by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[10px] text-[#E6EDF3]"
              >
                <option value="ALL">ALL SEVERITIES</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
              </select>
            }
          >
            <div className="space-y-2">
              {visibleFindings.map((finding) => (
                <button
                  key={finding.id}
                  type="button"
                  onClick={() => setSelectedId(finding.id)}
                  className={`w-full rounded border p-3 text-left text-xs ${
                    activeFinding?.id === finding.id
                      ? 'border-[#A3E635]/60 bg-[#1B232D]'
                      : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-[#A3E635]">{finding.id}</span>
                    <div className="flex gap-1">
                      <StatusBadge
                        label={finding.severity}
                        tone={finding.severity === 'CRITICAL' ? 'red' : 'orange'}
                      />
                      <StatusBadge label={finding.status} tone="neutral" />
                    </div>
                  </div>
                  <p className="mt-1.5 font-medium text-[#F8FAFC]">{finding.title}</p>
                  <p className="mt-1 font-mono text-[10px] text-[#6E7B88]">
                    {finding.target} · Confidence {(finding.confidence * 100).toFixed(0)}%
                  </p>
                </button>
              ))}
            </div>
          </Panel>

          {activeFinding && (
            <Panel
              title={activeFinding.title}
              subtitle={`${activeFinding.id} · CVSS ${activeFinding.cvssScore} · ${activeFinding.category}`}
              className="lg:col-span-7"
              actions={
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => markStatus('FIXED')}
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
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Summary &amp; Impact</p>
                    <p className="mt-1 text-[#CBD5E1]">{activeFinding.summary}</p>
                    <p className="mt-1 text-[11px] text-rose-300">{activeFinding.impact}</p>
                  </div>
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Expected vs Actual</p>
                    <p className="mt-1 text-emerald-300">Expected: {activeFinding.expectedBehavior}</p>
                    <p className="mt-1 text-amber-300">Actual: {activeFinding.actualBehavior}</p>
                  </div>
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  <CodeViewer title="Sanitized Request" code={activeFinding.sanitizedRequest} />
                  <CodeViewer title="Sanitized Response" code={activeFinding.targetResponse} />
                </div>

                <div className="rounded border border-violet-500/30 bg-violet-950/20 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-semibold text-violet-200">
                      <Bot className="h-3.5 w-3.5 text-violet-400" />
                      AI Remediation Assistant
                    </span>
                    <StatusBadge label="AI-GENERATED · VERIFY BEFORE APPLY" tone="violet" />
                  </div>
                  <p className="mt-1.5 text-[#CBD5E1]">{activeFinding.remediationFix}</p>
                  <CodeViewer
                    title="Defensive Patch Pattern"
                    code={activeFinding.remediationSnippet}
                    className="mt-2"
                  />
                  <ul className="mt-2 list-disc space-y-0.5 pl-4 text-[11px] text-[#9FB0C0]">
                    {activeFinding.validationSteps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
