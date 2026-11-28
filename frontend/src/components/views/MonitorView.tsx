import { useState } from 'react';
import { RefreshCw, Terminal } from 'lucide-react';
import { type AssessmentSummary, type AuditLogSummary } from '../../api/client';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface MonitorViewProps {
  assessments: AssessmentSummary[];
  selectedAssessmentKey: string;
  onSelectAssessmentKey: (key: string) => void;
  auditLogs: AuditLogSummary[];
  onRefresh: () => Promise<void>;
}

export function MonitorView({
  assessments,
  selectedAssessmentKey,
  onSelectAssessmentKey,
  auditLogs,
  onRefresh,
}: MonitorViewProps) {
  const [logFilter, setLogFilter] = useState('');
  const activeRun =
    assessments.find((a) => a.assessmentKey === selectedAssessmentKey) ?? assessments[0];

  const matchingLogs = auditLogs.filter((entry) => {
    if (logFilter.trim()) {
      const q = logFilter.trim().toLowerCase();
      return (
        entry.action.toLowerCase().includes(q) ||
        entry.actorUsername.toLowerCase().includes(q) ||
        (entry.resourceId ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  const plannedEngines = Array.isArray(activeRun?.summary?.plannedEngines)
    ? (activeRun.summary.plannedEngines as string[])
    : [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Live Assessment Monitor
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Inspect orchestration state, planned engines, and audit events. Streaming execution
            workers connect in Phases 4–7 &amp; 10–11.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRefresh()}
          className="inline-flex items-center gap-1.5 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
        >
          <RefreshCw className="h-3.5 w-3.5 text-[#A3E635]" /> Poll Control Plane State
        </button>
      </div>

      {!activeRun ? (
        <EmptyState
          title="No assessment run selected"
          description="Queue an assessment in Assessment Center to inspect its orchestration telemetry."
        />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">Assessment Key</p>
              <p className="mt-1 font-mono text-sm font-semibold text-[#A3E635]">
                {activeRun.assessmentKey}
              </p>
            </div>
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">Target &amp; Mode</p>
              <p className="mt-1 truncate text-xs font-semibold text-[#E6EDF3]">
                {activeRun.assetName} ({activeRun.mode})
              </p>
            </div>
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">State (Redis/Postgres)</p>
              <div className="mt-1">
                <StatusBadge label={activeRun.status} tone="cyan" />
              </div>
            </div>
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">Suites Queued</p>
              <p className="mt-1 font-mono text-sm font-semibold text-[#E6EDF3]">
                {activeRun.categories.length} Categories
              </p>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Panel
              title="Run Switcher & Engine Pipeline"
              subtitle="Select a persisted run and inspect assigned QA/Security adapters"
            >
              <select
                aria-label="Inspect Assessment Run"
                value={activeRun.assessmentKey}
                onChange={(e) => onSelectAssessmentKey(e.target.value)}
                className="mb-3 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              >
                {assessments.map((r) => (
                  <option key={r.id} value={r.assessmentKey}>
                    {r.assessmentKey} — {r.assetName} ({r.status})
                  </option>
                ))}
              </select>

              <div className="space-y-2">
                <p className="text-[11px] font-medium text-[#9FB0C0]">Planned Engines</p>
                <div className="flex flex-wrap gap-1.5">
                  {plannedEngines.length > 0 ? (
                    plannedEngines.map((eng) => <StatusBadge key={eng} label={eng} tone="violet" />)
                  ) : (
                    <StatusBadge label={activeRun.mode} tone="violet" />
                  )}
                </div>

                <p className="pt-2 text-[11px] font-medium text-[#9FB0C0]">Queued Test Categories</p>
                <div className="flex flex-wrap gap-1.5">
                  {activeRun.categories.map((cat) => (
                    <StatusBadge key={cat} label={cat} tone="neutral" />
                  ))}
                </div>
              </div>
            </Panel>

            <Panel
              title="Terminal Event & Evidence Stream"
              subtitle="Live audit entries from PostgreSQL audit_logs"
              actions={<Terminal className="h-4 w-4 text-[#A3E635]" />}
            >
              <input
                value={logFilter}
                onChange={(e) => setLogFilter(e.target.value)}
                placeholder="Filter logs by action, actor, or ID..."
                className="mb-2.5 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-[11px] text-[#E6EDF3]"
              />
              <CodeViewer
                title={`stream://${activeRun.assessmentKey}`}
                code={
                  matchingLogs.length > 0
                    ? matchingLogs
                        .slice(0, 15)
                        .map(
                          (l) =>
                            `[${l.createdAt}] ${l.outcome.padEnd(7)} ${l.action} resource=${l.resourceType}:${l.resourceId ?? '-'} corr=${l.correlationId ?? 'none'}`,
                        )
                        .join('\n')
                    : `[INFO] Assessment ${activeRun.assessmentKey} state=${activeRun.status}. Waiting for Phase 4-7 worker execution.`
                }
              />
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
