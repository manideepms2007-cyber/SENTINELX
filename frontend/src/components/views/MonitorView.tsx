import { useEffect, useState } from 'react';
import { Download, FileCode2, Image as ImageIcon, Play, RefreshCw, ShieldAlert, Terminal, X } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AssessmentSummary,
  type AuditLogSummary,
  type ExecutionJobSummary,
  type QaAssessmentResultResponse,
  type QaEvidenceArtifactSummary,
  type ScannerRawEvidenceResponse,
  type SecurityScanResultResponse,
} from '../../api/client';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface MonitorViewProps {
  token: string;
  projectKey?: string;
  assessments: AssessmentSummary[];
  selectedAssessmentKey: string;
  onSelectAssessmentKey: (key: string) => void;
  auditLogs: AuditLogSummary[];
  canRun: boolean;
  onRefresh: () => Promise<void>;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

export function MonitorView({
  token,
  projectKey,
  assessments,
  selectedAssessmentKey,
  onSelectAssessmentKey,
  auditLogs,
  canRun,
  onRefresh,
  onStatus,
  onError,
}: MonitorViewProps) {
  const [logFilter, setLogFilter] = useState('');
  const [qaResult, setQaResult] = useState<QaAssessmentResultResponse | null>(null);
  const [secResult, setSecResult] = useState<SecurityScanResultResponse | null>(null);
  const [artifacts, setArtifacts] = useState<QaEvidenceArtifactSummary[]>([]);
  const [jobs, setJobs] = useState<ExecutionJobSummary[]>([]);
  const [selectedUiEngine, setSelectedUiEngine] = useState<'PLAYWRIGHT' | 'SELENIUM' | 'BOTH'>('PLAYWRIGHT');
  const [rawEvidence, setRawEvidence] = useState<ScannerRawEvidenceResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [previewObjectUrl, setPreviewObjectUrl] = useState<string | null>(null);
  const [previewLabel, setPreviewLabel] = useState<string>('');

  const activeRun =
    assessments.find((a) => a.assessmentKey === selectedAssessmentKey) ?? assessments[0];
  const activeRunKey = activeRun?.assessmentKey ?? '';
  const activeRunStatus = activeRun?.status ?? '';
  const activeRunCompletedAt = activeRun?.completedAt ?? '';
  const activeQaResult =
    activeRun && qaResult?.assessment?.assessmentKey === activeRun.assessmentKey ? qaResult : null;
  const activeSecResult =
    activeRun && secResult?.assessment?.assessmentKey === activeRun.assessmentKey ? secResult : null;
  const activeRawEvidence =
    rawEvidence && activeSecResult?.scans?.some((s) => s.id === rawEvidence.scanId)
      ? rawEvidence
      : null;

  useEffect(() => {
    if (!activeRunKey) {
      return;
    }
    let active = true;
    Promise.allSettled([
      sentinelApi.getQaResults(token, activeRunKey),
      sentinelApi.getSecurityResults(token, activeRunKey),
      sentinelApi.listAssessmentArtifacts(token, activeRunKey),
      projectKey ? sentinelApi.listProjectJobs(token, projectKey) : Promise.resolve<ExecutionJobSummary[]>([]),
    ]).then(([qaRes, secRes, artRes, jobRes]) => {
      if (!active) return;
      if (qaRes.status === 'fulfilled') {
        setQaResult(qaRes.value);
      } else if (qaRes.reason instanceof ApiClientError && qaRes.reason.status !== 404) {
        onError(`[${qaRes.reason.errorCode}] ${qaRes.reason.message}`);
      }
      if (secRes.status === 'fulfilled') {
        setSecResult(secRes.value);
      } else if (secRes.reason instanceof ApiClientError && secRes.reason.status !== 404) {
        onError(`[${secRes.reason.errorCode}] ${secRes.reason.message}`);
      }
      if (artRes.status === 'fulfilled') {
        setArtifacts(artRes.value);
      } else {
        setArtifacts([]);
        if (artRes.reason instanceof ApiClientError && artRes.reason.status !== 404) {
          onError(`[${artRes.reason.errorCode}] ${artRes.reason.message}`);
        }
      }
      if (jobRes.status === 'fulfilled') {
        setJobs(jobRes.value);
      } else if (jobRes.reason instanceof ApiClientError && jobRes.reason.status !== 404) {
        onError(`[${jobRes.reason.errorCode}] ${jobRes.reason.message}`);
      }
    });
    return () => {
      active = false;
    };
  }, [activeRunCompletedAt, activeRunKey, activeRunStatus, onError, projectKey, token]);

  useEffect(() => {
    return () => {
      if (previewObjectUrl) {
        URL.revokeObjectURL(previewObjectUrl);
      }
    };
  }, [previewObjectUrl]);

  async function handleRunQa() {
    if (!activeRun) return;
    setBusy(true);
    try {
      const res = await sentinelApi.executeQa(token, activeRun.assessmentKey, {
        p95BudgetMs: 2000,
        captureScreenshot: true,
        enableBrowserCapture: true,
        captureTrace: true,
        executeMultiStepJourney: true,
        uiEngine: selectedUiEngine,
        runApiMutations: true,
      });
      setQaResult(res);
      if (res.artifacts) {
        setArtifacts(res.artifacts);
      }
      await onRefresh();
      onStatus(
        `QA run completed for ${activeRun.assessmentKey} (${selectedUiEngine}): ${res.passedCount} passed, ${res.failedCount} failed`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'QA run failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleCancelJob(jobKey: string) {
    setBusy(true);
    try {
      const updated = await sentinelApi.cancelExecutionJob(token, jobKey);
      setJobs((prev) => prev.map((j) => (j.jobKey === jobKey ? updated : j)));
      onStatus(`Cancelled execution job ${jobKey}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Job cancel failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRunSecurity() {
    if (!activeRun) return;
    setBusy(true);
    try {
      const res = await sentinelApi.executeSecurity(token, activeRun.assessmentKey, { profile: 'SAFE' });
      setSecResult(res);
      await onRefresh();
      onStatus(
        `Security scan completed for ${activeRun.assessmentKey}: ${res.sastCount} SAST, ${res.scaCount} SCA, ${res.secretsCount} Secret finding(s)`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Security scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRunDast(includeAgenticAi = false) {
    if (!activeRun) return;
    setBusy(true);
    try {
      const res = await sentinelApi.executeDast(
        token,
        activeRun.assessmentKey,
        includeAgenticAi
          ? { profile: 'STANDARD', scanners: ['OWASP_ZAP', 'API_SECURITY', 'AI_LLM_SECURITY'] }
          : { profile: 'SAFE' },
      );
      setSecResult(res);
      await onRefresh();
      onStatus(
        `${includeAgenticAi ? 'Agentic AI & ' : ''}DAST/API scan completed for ${activeRun.assessmentKey}: ${res.dastCount ?? 0} OWASP ZAP, ${res.apiSecurityCount ?? 0} API Security finding(s)`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'DAST scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectRawEvidence(scanId: number) {
    try {
      const evidence = await sentinelApi.getScanRawEvidence(token, scanId);
      setRawEvidence(evidence);
    } catch (err) {
      onError(
        err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Unable to load MongoDB evidence',
      );
    }
  }

  async function handleOpenScreenshot(url: string, label: string) {
    try {
      if (previewObjectUrl) {
        URL.revokeObjectURL(previewObjectUrl);
      }
      const blobUrl = await sentinelApi.fetchAuthenticatedBlobUrl(token, url);
      setPreviewObjectUrl(blobUrl);
      setPreviewLabel(label);
    } catch (err) {
      onError(
        err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Unable to load screenshot',
      );
    }
  }

  async function handleDownloadTrace(url: string, traceFileName: string) {
    try {
      await sentinelApi.downloadAuthenticatedArtifact(token, url, traceFileName);
      onStatus(`Downloaded Playwright trace bundle ${traceFileName}`);
    } catch (err) {
      onError(
        err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Unable to download Playwright trace',
      );
    }
  }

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
            Inspect QA checks, screenshots, SAST/SCA, DAST/API scans,
            MongoDB evidence, and audit telemetry.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canRun && activeRun && activeRun.mode !== 'WHITE_BOX' && (
            <>
              <select
                aria-label="Monitor QA Engine Selector"
                value={selectedUiEngine}
                onChange={(e) => setSelectedUiEngine(e.target.value as 'PLAYWRIGHT' | 'SELENIUM' | 'BOTH')}
                className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1.5 font-mono text-[11px] text-[#E6EDF3]"
              >
                <option value="PLAYWRIGHT">Playwright</option>
                <option value="SELENIUM">Selenium</option>
                <option value="BOTH">Playwright + Selenium</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRunQa()}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {busy ? 'Running QA...' : 'Run QA Engine'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRunDast(false)}
                className="inline-flex items-center gap-1.5 rounded border border-violet-500/40 bg-violet-500/10 px-3 py-1.5 text-xs font-semibold text-violet-300 hover:bg-violet-500/20 disabled:opacity-50"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {busy ? 'Probing...' : 'Run DAST/API'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRunDast(true)}
                className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {busy ? 'Probing...' : 'Run Agentic AI & DAST'}
              </button>
            </>
          )}
          {canRun && activeRun && activeRun.repositoryUrl && activeRun.mode !== 'BLACK_BOX' && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRunSecurity()}
              className="inline-flex items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-300 hover:bg-amber-500/20 disabled:opacity-50"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              {busy ? 'Scanning...' : 'Run SAST/SCA'}
            </button>
          )}
          <button
            type="button"
            onClick={() => void onRefresh()}
            className="inline-flex items-center gap-1.5 rounded border border-[#2B3746] bg-[#151B22] px-3 py-1.5 text-xs text-[#CBD5E1] hover:border-[#A3E635]"
          >
            <RefreshCw className="h-3.5 w-3.5 text-[#A3E635]" /> Poll Control Plane State
          </button>
        </div>
      </div>

      {!activeRun ? (
        <EmptyState
          title="No assessment run selected"
          description="Queue an assessment in Assessment Center to inspect its live QA execution telemetry."
        />
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">Assessment Key</p>
              <p className="mt-1 font-mono text-sm font-semibold text-[#A3E635]">
                {activeRun.assessmentKey}
              </p>
              <p className="mt-0.5 truncate text-[11px] text-[#8B98A5]">
                {activeRun.assetName} ({activeRun.mode})
              </p>
            </div>
            <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
              <p className="text-[10px] uppercase text-[#6E7B88]">State (Redis/Postgres)</p>
              <div className="mt-1">
                <StatusBadge
                  label={activeRun.status}
                  tone={
                    activeRun.status === 'COMPLETED'
                      ? 'green'
                      : activeRun.status === 'FAILED' || activeRun.status === 'BLOCKED_BY_POLICY'
                        ? 'red'
                        : 'cyan'
                  }
                />
              </div>
              <p className="mt-1 font-mono text-[10px] text-[#8B98A5]">
                {activeRun.categories.length} categories configured
              </p>
            </div>
            {activeRun.mode === 'WHITE_BOX' ? (
              <>
                <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
                  <p className="text-[10px] uppercase text-[#6E7B88]">White-Box Scanners &amp; Deps</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#E6EDF3]">
                    {activeSecResult
                      ? `${activeSecResult.scans.length} Scanners · ${activeSecResult.totalDependencies} Deps`
                      : 'Pending Scan'}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                    {activeSecResult
                      ? `${activeSecResult.vulnerabilities.length} persisted finding(s)`
                      : 'Trigger Run SAST/SCA'}
                  </p>
                </div>
                <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
                  <p className="text-[10px] uppercase text-[#6E7B88]">SAST · SCA · Secrets</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#E6EDF3]">
                    {activeSecResult
                      ? `${activeSecResult.sastCount} / ${activeSecResult.scaCount} / ${activeSecResult.secretsCount}`
                      : '—'}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                    White-box scan telemetry
                  </p>
                </div>
              </>
            ) : (
              <>
                <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
                  <p className="text-[10px] uppercase text-[#6E7B88]">QA Execution Checks</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#E6EDF3]">
                    {activeQaResult
                      ? `${activeQaResult.passedCount} Pass / ${activeQaResult.failedCount} Fail`
                      : 'Pending Run'}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                    {activeQaResult
                      ? `${activeQaResult.bugs.length} defect(s) logged`
                      : 'Trigger Run QA Engine'}
                  </p>
                </div>
                <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-3.5">
                  <p className="text-[10px] uppercase text-[#6E7B88]">Latency &amp; A11y Score</p>
                  <p className="mt-1 font-mono text-sm font-semibold text-[#E6EDF3]">
                    {activeQaResult
                      ? `${activeQaResult.p95LatencyMs}ms p95 · ${
                          activeQaResult.accessibilityScore !== null &&
                          activeQaResult.accessibilityScore !== undefined
                            ? `${activeQaResult.accessibilityScore}/100`
                            : 'A11y Not evaluated'
                        }`
                      : '—'}
                  </p>
                  <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                    {activeQaResult ? `Total ${activeQaResult.totalDurationMs}ms` : 'QA probe telemetry'}
                  </p>
                </div>
              </>
            )}
          </div>

          {activeRun.summary?.qaStatus === 'FAILED' &&
            typeof activeRun.summary.qaError === 'string' && (
              <div
                role="alert"
                className="rounded border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 font-mono text-xs text-rose-200"
              >
                QA Execution Error: {activeRun.summary.qaError}
              </div>
            )}

          {activeRun.summary?.securityStatus === 'FAILED' &&
            typeof activeRun.summary.securityError === 'string' && (
              <div
                role="alert"
                className="rounded border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 font-mono text-xs text-rose-200"
              >
                Security Worker Error: {activeRun.summary.securityError}
              </div>
            )}

          {activeRun.summary?.dastStatus === 'FAILED' &&
            typeof activeRun.summary.dastError === 'string' && (
              <div
                role="alert"
                className="rounded border border-rose-500/40 bg-rose-950/40 px-4 py-2.5 font-mono text-xs text-rose-200"
              >
                DAST/API Worker Error: {activeRun.summary.dastError}
              </div>
            )}

          {activeRun.mode !== 'WHITE_BOX' && (
            <Panel
              title="Executed QA Checks & Screenshot Evidence"
              subtitle={`Persisted test_executions for ${activeRun.assessmentKey}`}
            >
            {!activeQaResult || activeQaResult.executions.length === 0 ? (
              <EmptyState
                title="No QA test executions recorded yet"
                description="Click Run QA Engine above to execute HTTP, DOM, Performance, Accessibility, and Compatibility probes."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1F2833] font-mono text-[10px] uppercase text-[#6E7B88]">
                      <th className="py-2 pr-3">Case Key</th>
                      <th className="py-2 pr-3">Suite</th>
                      <th className="py-2 pr-3">Check Title</th>
                      <th className="py-2 pr-3">Client / Runner</th>
                      <th className="py-2 pr-3">Duration</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 text-right">Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1F2833]">
                    {activeQaResult.executions.map((exec) => (
                      <tr key={exec.id} className="hover:bg-[#10151B]">
                        <td className="py-2 pr-3 font-mono font-semibold text-[#A3E635]">
                          {exec.caseKey}
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge label={exec.suiteType} tone="violet" />
                        </td>
                        <td className="py-2 pr-3">
                          <span className="text-[#E6EDF3]">{exec.title}</span>
                          {exec.healingSummary && (
                            <span className="mt-0.5 block font-mono text-[10px] text-amber-300">
                              Self-Healed ({exec.healedLocatorCount ?? 0}): {exec.healingSummary}
                            </span>
                          )}
                          {exec.domDigest && (
                            <span className="mt-0.5 block font-mono text-[10px] text-[#6E7B88]">
                              DOM Digest: {exec.domDigest}
                            </span>
                          )}
                          {exec.failureReason && (
                            <span className="mt-0.5 block font-mono text-[10px] text-rose-300">
                              {exec.failureCategory && exec.failureCategory !== 'NONE'
                                ? `[${exec.failureCategory}] `
                                : ''}
                              {exec.failureReason}
                            </span>
                          )}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-[#9FB0C0]">
                          {exec.browserOrClient ?? 'QA_RUNNER'}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[#CBD5E1]">{exec.durationMs}ms</td>
                        <td className="py-2 pr-3">
                          <StatusBadge
                            label={exec.status}
                            tone={
                              exec.status === 'PASSED'
                                ? 'green'
                                : exec.status === 'SKIPPED'
                                  ? 'neutral'
                                  : 'red'
                            }
                          />
                        </td>
                        <td className="py-2 text-right">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            {exec.screenshotUrl && (
                              <button
                                type="button"
                                onClick={() =>
                                  void handleOpenScreenshot(
                                    exec.screenshotUrl as string,
                                    `${activeRun.assessmentKey} · ${exec.caseKey}`,
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                              >
                                <ImageIcon className="h-3 w-3 text-[#A3E635]" /> Screenshot
                              </button>
                            )}
                            {exec.traceUrl && (
                              <button
                                type="button"
                                onClick={() =>
                                  void handleDownloadTrace(
                                    exec.traceUrl as string,
                                    exec.tracePath ?? `${activeRun.assessmentKey}-trace.zip`,
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded border border-sky-500/40 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-500/10"
                              >
                                <Download className="h-3 w-3" /> Trace (.zip)
                              </button>
                            )}
                            {!exec.screenshotUrl && !exec.traceUrl && (
                              <span className="font-mono text-[10px] text-[#6E7B88]">—</span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            </Panel>
          )}

          {previewObjectUrl && (
            <Panel
              title={`Captured Screenshot Evidence — ${previewLabel}`}
              subtitle="Authenticated PNG artifact streamed from SentinelX evidence store"
              actions={
                <button
                  type="button"
                  onClick={() => {
                    URL.revokeObjectURL(previewObjectUrl);
                    setPreviewObjectUrl(null);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1]"
                >
                  <X className="h-3 w-3" /> Close
                </button>
              }
            >
              <img
                src={previewObjectUrl}
                alt={`Screenshot for ${previewLabel}`}
                className="max-h-[420px] w-auto rounded border border-[#2B3746] bg-[#0A0D10]"
              />
            </Panel>
          )}

          {artifacts.length > 0 && (
            <Panel
              title={`Evidence Collector Vault (${artifacts.length})`}
              subtitle={`Screenshots, Playwright .zip traces, HAR network logs, console telemetry & OpenAPI mutation reports for ${activeRun.assessmentKey}`}
            >
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {artifacts.map((art) => (
                  <div
                    key={art.id}
                    className="flex flex-col justify-between rounded border border-[#1F2833] bg-[#0A0D10] p-3 text-xs"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        <StatusBadge label={art.artifactType} tone="cyan" />
                        <span className="font-mono text-[10px] text-[#6E7B88]">{art.storageBackend}</span>
                      </div>
                      <p className="mt-1.5 truncate font-mono font-medium text-[#E6EDF3]">{art.fileName}</p>
                      <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                        {art.byteSize} bytes · {art.sha256Digest ? `sha256:${art.sha256Digest.slice(0, 12)}` : 'verified'}
                      </p>
                    </div>
                    <div className="mt-2.5 flex items-center gap-2">
                      {art.contentType.includes('image/png') && (
                        <button
                          type="button"
                          onClick={() => void handleOpenScreenshot(art.downloadUrl, art.fileName)}
                          className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                        >
                          <ImageIcon className="h-3 w-3 text-[#A3E635]" /> Preview
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleDownloadTrace(art.downloadUrl, art.fileName)}
                        className="inline-flex items-center gap-1 rounded border border-sky-500/40 px-2 py-1 text-[11px] text-sky-300 hover:bg-sky-500/10"
                      >
                        <Download className="h-3 w-3" /> Download
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          )}

          {jobs.length > 0 && (
            <Panel
              title={`Execution Job Lifecycle Queue (${jobs.length})`}
              subtitle="Non-root sandboxed worker jobs, retry tracking & self-hosted agent leases"
            >
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1F2833] font-mono text-[10px] uppercase text-[#6E7B88]">
                      <th className="py-2 pr-3">Job Key</th>
                      <th className="py-2 pr-3">Type</th>
                      <th className="py-2 pr-3">Target</th>
                      <th className="py-2 pr-3">Sandbox</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1F2833]">
                    {jobs.slice(0, 8).map((job) => (
                      <tr key={job.id} className="hover:bg-[#10151B]">
                        <td className="py-2 pr-3 font-mono font-semibold text-[#A3E635]">{job.jobKey}</td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-[#E6EDF3]">{job.jobType}</td>
                        <td className="py-2 pr-3 font-mono text-[11px] text-[#9FB0C0]">
                          {job.executionTarget}
                          {job.assignedAgentKey ? ` (${job.assignedAgentKey})` : ''}
                        </td>
                        <td className="py-2 pr-3 font-mono text-[10px] text-[#8B98A5]">
                          {job.sandboxPolicy?.user
                            ? String(job.sandboxPolicy.user)
                            : job.executionTarget === 'CONTROL_PLANE_SANDBOX'
                              ? 'host-process'
                              : 'policy-unset'} · {job.attemptCount}/{job.maxRetries} retries
                        </td>
                        <td className="py-2 pr-3">
                          <StatusBadge
                            label={job.status}
                            tone={job.status === 'COMPLETED' ? 'green' : job.status === 'FAILED' || job.status === 'TIMED_OUT' ? 'red' : 'cyan'}
                          />
                        </td>
                        <td className="py-2 text-right">
                          {['QUEUED', 'LEASED', 'RUNNING'].includes(job.status) && canRun ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleCancelJob(job.jobKey)}
                              className="rounded border border-rose-500/40 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/10"
                            >
                              Cancel
                            </button>
                          ) : (
                            <span className="font-mono text-[10px] text-[#6E7B88]">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}

          {(activeSecResult?.scans.length || activeRun.mode !== 'WHITE_BOX' || activeRun.repositoryUrl) && (
            <Panel
              title={`Security Scans — DAST, API, SAST, SCA & Secrets (${activeSecResult?.scans.length ?? 0})`}
              subtitle={
                activeSecResult
                  ? `DAST: ${activeSecResult.dastCount ?? 0} · API: ${activeSecResult.apiSecurityCount ?? 0} · SAST: ${activeSecResult.sastCount} · SCA: ${activeSecResult.scaCount} · Secrets: ${activeSecResult.secretsCount} · Deps: ${activeSecResult.totalDependencies}`
                  : `Persisted security scans for ${activeRun.assessmentKey}`
              }
            >
              {!activeSecResult || activeSecResult.scans.length === 0 ? (
                <EmptyState
                  title="No security scans recorded yet"
                  description="Click Run DAST/API or Run SAST/SCA above to execute OWASP ZAP, API Security, Semgrep, Trivy, or Gitleaks."
                />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1F2833] font-mono text-[10px] uppercase text-[#6E7B88]">
                        <th className="py-2 pr-3">Scanner</th>
                        <th className="py-2 pr-3">Type</th>
                        <th className="py-2 pr-3">Profile</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">Mongo Evidence ID</th>
                        <th className="py-2 text-right">Evidence</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1F2833]">
                      {activeSecResult.scans.map((scan) => (
                        <tr key={scan.id} className="hover:bg-[#10151B]">
                          <td className="py-2 pr-3 font-mono font-semibold text-[#A3E635]">
                            {scan.scannerName}
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge label={scan.scanType} tone="cyan" />
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-[#9FB0C0]">
                            {scan.profile}
                          </td>
                          <td className="py-2 pr-3">
                            <StatusBadge
                              label={scan.status}
                              tone={scan.status === 'COMPLETED' ? 'green' : 'amber'}
                            />
                          </td>
                          <td className="py-2 pr-3 font-mono text-[10px] text-[#8B98A5]">
                            {scan.rawEvidenceDocId ?? '—'}
                          </td>
                          <td className="py-2 text-right">
                            {scan.rawEvidenceDocId ? (
                              <button
                                type="button"
                                onClick={() => void handleInspectRawEvidence(scan.id)}
                                className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                              >
                                <FileCode2 className="h-3 w-3 text-[#A3E635]" /> Raw Evidence
                              </button>
                            ) : (
                              <span className="font-mono text-[10px] text-[#6E7B88]">—</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          )}

          {activeRawEvidence && (
            <Panel
              title={`MongoDB Raw Scanner Evidence — ${activeRawEvidence.scannerName} (Scan #${activeRawEvidence.scanId})`}
              subtitle={`SHA-256: ${activeRawEvidence.payloadSha256} · Schema v${activeRawEvidence.schemaVersion}`}
              actions={
                <button
                  type="button"
                  onClick={() => setRawEvidence(null)}
                  className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1]"
                >
                  <X className="h-3 w-3" /> Close
                </button>
              }
            >
              <CodeViewer
                title={`mongodb://scanner_outputs/${activeRawEvidence.scanId}/${activeRawEvidence.scannerName}`}
                code={JSON.stringify(activeRawEvidence.rawPayload, null, 2)}
              />
            </Panel>
          )}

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
                    : `No audit log entries recorded yet for ${activeRun.assessmentKey} (status=${activeRun.status}).`
                }
              />
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
