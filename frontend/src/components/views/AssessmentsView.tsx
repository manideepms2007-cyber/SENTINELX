import { useState, type FormEvent } from 'react';
import { Activity, GitCompare, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  TESTING_CATEGORIES,
  type AssessmentMode,
  type AssessmentSummary,
  type AssetSummary,
} from '../../api/client';
import { EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface AssessmentsViewProps {
  token: string;
  projectKey: string;
  assets: AssetSummary[];
  assessments: AssessmentSummary[];
  canRun: boolean;
  preselectedCategories?: string[];
  onRefresh: () => Promise<void>;
  onInspectRun: (assessmentKey: string) => void;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

export function AssessmentsView({
  token,
  projectKey,
  assets,
  assessments,
  canRun,
  preselectedCategories,
  onRefresh,
  onInspectRun,
  onStatus,
  onError,
}: AssessmentsViewProps) {
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [modeOverride, setModeOverride] = useState<AssessmentMode | null>(null);
  const [fullAssessment, setFullAssessment] = useState(!preselectedCategories?.length);
  const [selectedCategories, setSelectedCategories] = useState<string[]>(
    preselectedCategories?.length
      ? preselectedCategories
      : ['FUNCTIONAL_QA', 'API_TESTING', 'SECURITY_TESTING'],
  );
  const [intensity, setIntensity] = useState<'BASIC' | 'STANDARD' | 'COMPREHENSIVE'>('STANDARD');
  const [uiEngine, setUiEngine] = useState<'PLAYWRIGHT' | 'SELENIUM' | 'BOTH'>('PLAYWRIGHT');
  const [executionTarget, setExecutionTarget] = useState<
    'CONTROL_PLANE_SANDBOX' | 'EPHEMERAL_CONTAINER' | 'SELF_HOSTED_AGENT'
  >('CONTROL_PLANE_SANDBOX');
  const [openApiSpecUrl, setOpenApiSpecUrl] = useState('');
  const [runApiMutations, setRunApiMutations] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [busy, setBusy] = useState(false);

  const [compareLeft, setCompareLeft] = useState('');
  const [compareRight, setCompareRight] = useState('');

  const effectiveAssetId =
    selectedAssetId && assets.some((a) => String(a.id) === selectedAssetId)
      ? selectedAssetId
      : assets[0]
        ? String(assets[0].id)
        : '';
  const selectedAsset = assets.find((a) => String(a.id) === effectiveAssetId) ?? null;
  const effectiveMode: AssessmentMode =
    modeOverride ?? (selectedAsset?.assetType === 'REPOSITORY' ? 'WHITE_BOX' : 'FULL');
  const missingRepoForWhiteBox =
    effectiveMode === 'WHITE_BOX' && (!selectedAsset || !selectedAsset.repositoryUrl);

  const filteredRuns = assessments.filter((run) =>
    statusFilter === 'ALL' ? true : run.status === statusFilter,
  );

  const leftRun =
    assessments.find((r) => r.assessmentKey === compareLeft) ?? assessments[1] ?? assessments[0];
  const rightRun =
    assessments.find((r) => r.assessmentKey === compareRight) ?? assessments[0];

  function toggleCategory(category: string) {
    setSelectedCategories((prev) =>
      prev.includes(category) ? prev.filter((item) => item !== category) : [...prev, category],
    );
  }

  function budgetForIntensity(level: 'BASIC' | 'STANDARD' | 'COMPREHENSIVE') {
    if (level === 'BASIC') return 3500;
    if (level === 'COMPREHENSIVE') return 1200;
    return 2000;
  }

  function dastProfileForIntensity(level: 'BASIC' | 'STANDARD' | 'COMPREHENSIVE') {
    if (level === 'BASIC') return 'PASSIVE' as const;
    if (level === 'COMPREHENSIVE') return 'STANDARD' as const;
    return 'SAFE' as const;
  }

  async function executeAssessmentPipeline(
    assessmentKey: string,
    mode: AssessmentMode,
    hasRepo: boolean,
    categories: string[],
    prefixLabel: string,
  ) {
    if (mode === 'WHITE_BOX') {
      const sec = await sentinelApi.executeSecurity(token, assessmentKey, { profile: 'SAFE' });
      onStatus(
        `${prefixLabel} WHITE_BOX ${assessmentKey}: ${sec.sastCount} SAST, ${sec.scaCount} SCA, ${sec.secretsCount} Secret finding(s)`,
      );
      return;
    }

    if (executionTarget !== 'CONTROL_PLANE_SANDBOX') {
      const queued = await sentinelApi.submitExecutionJob(token, assessmentKey, {
        jobType: `QA_${uiEngine}`,
        executionTarget,
        uiEngine,
        p95BudgetMs: budgetForIntensity(intensity),
        captureScreenshot: true,
        enableBrowserCapture: true,
        captureTrace: true,
        executeMultiStepJourney: true,
        openApiSpecUrl: openApiSpecUrl.trim() || undefined,
        runApiMutations,
      });
      onStatus(
        `${prefixLabel} queued ${queued.jobKey} (${queued.executionTarget}) for ${assessmentKey}`,
      );
      return;
    }

    const qa = await sentinelApi.executeQa(token, assessmentKey, {
      p95BudgetMs: budgetForIntensity(intensity),
      captureScreenshot: true,
      enableBrowserCapture: true,
      captureTrace: true,
      executeMultiStepJourney: true,
      uiEngine,
      openApiSpecUrl: openApiSpecUrl.trim() || undefined,
      runApiMutations,
    });
    const notes: string[] = [];
    const wantsDast = categories.some(
      (c) => c === 'SECURITY_TESTING' || c === 'API_TESTING' || c === 'CONFIGURATION_TESTING',
    );
    if (wantsDast) {
      const dast = await sentinelApi.executeDast(token, assessmentKey, {
        profile: dastProfileForIntensity(intensity),
      });
      notes.push(
        `${dast.dastCount ?? 0} DAST / ${dast.apiSecurityCount ?? 0} API finding(s)`,
      );
    }
    if (mode === 'FULL' && hasRepo) {
      const sec = await sentinelApi.executeSecurity(token, assessmentKey, { profile: 'SAFE' });
      notes.push(`${sec.vulnerabilities?.length ?? 0} white-box finding(s)`);
    }
    const suffix = notes.length > 0 ? ` · ${notes.join(' · ')}` : '';
    onStatus(
      `${prefixLabel} ${mode} ${assessmentKey}: ${qa.passedCount} passed, ${qa.failedCount} failed (${qa.totalDurationMs}ms)${suffix}`,
    );
  }

  async function runQaOnAssessment(assessmentKey: string) {
    setBusy(true);
    try {
      const qa = await sentinelApi.executeQa(token, assessmentKey, {
        p95BudgetMs: budgetForIntensity(intensity),
        captureScreenshot: true,
        enableBrowserCapture: true,
        captureTrace: true,
        executeMultiStepJourney: true,
        uiEngine,
        openApiSpecUrl: openApiSpecUrl.trim() || undefined,
        runApiMutations,
      });
      await onRefresh();
      onStatus(
        `Completed QA execution for ${assessmentKey}: ${qa.passedCount} passed, ${qa.failedCount} failed, ${qa.bugs.length} defect(s) logged`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'QA execution failed');
    } finally {
      setBusy(false);
    }
  }

  async function runDastOnAssessment(assessmentKey: string) {
    setBusy(true);
    try {
      const dast = await sentinelApi.executeDast(token, assessmentKey, {
        profile: dastProfileForIntensity(intensity),
      });
      await onRefresh();
      onStatus(
        `Completed DAST/API scan for ${assessmentKey}: ${dast.dastCount ?? 0} OWASP ZAP, ${dast.apiSecurityCount ?? 0} API Security finding(s)`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'DAST scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function runSecurityOnAssessment(assessmentKey: string) {
    setBusy(true);
    try {
      const sec = await sentinelApi.executeSecurity(token, assessmentKey, { profile: 'SAFE' });
      await onRefresh();
      onStatus(
        `Completed white-box security scan for ${assessmentKey}: ${sec.sastCount} SAST, ${sec.scaCount} SCA, ${sec.secretsCount} Secret finding(s)`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Security scan failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleLaunch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!projectKey || !effectiveAssetId) return;
    setBusy(true);
    let createdPersisted = false;
    try {
      const targetAsset = assets.find((a) => String(a.id) === effectiveAssetId);
      const cats = fullAssessment ? [...TESTING_CATEGORIES] : selectedCategories;
      const created = await sentinelApi.createAssessment(token, projectKey, {
        assetId: Number(effectiveAssetId),
        mode: effectiveMode,
        fullAssessment,
        categories: cats,
      });
      createdPersisted = true;
      await executeAssessmentPipeline(
        created.assessmentKey,
        created.mode,
        Boolean(targetAsset?.repositoryUrl),
        created.categories,
        'Completed',
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Launch failed');
    } finally {
      if (createdPersisted) {
        await onRefresh();
      }
      setBusy(false);
    }
  }

  async function handleRetest(assessmentKey: string) {
    setBusy(true);
    let retestPersisted = false;
    try {
      const retest = await sentinelApi.retestAssessment(token, assessmentKey);
      retestPersisted = true;
      await executeAssessmentPipeline(
        retest.assessmentKey,
        retest.mode,
        Boolean(retest.repositoryUrl),
        retest.categories,
        `Completed retest (parent ${assessmentKey})`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Retest failed');
    } finally {
      if (retestPersisted) {
        await onRefresh();
      }
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">Assessment Center</h1>
          <p className="text-xs text-[#8B98A5]">
            Configure Black-box, White-box, Full 10-category assessments, focused Retests, and run
            comparisons.
          </p>
        </div>
        <StatusBadge label={`${assessments.length} RECORDED RUNS`} tone="cyan" />
      </div>

      {canRun && (
        <Panel
          title="Unified Assessment Launch Wizard"
          subtitle="Fail-closed TargetScopeService verification runs automatically before queuing"
        >
          <form onSubmit={(e) => void handleLaunch(e)} className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-4">
              <label className="text-xs text-[#9FB0C0]">
                1. Target Application
                <select
                  aria-label="Assessment Target App"
                  value={effectiveAssetId}
                  onChange={(e) => {
                    setSelectedAssetId(e.target.value);
                    setModeOverride(null);
                  }}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  {assets.length === 0 && <option value="">Onboard a target first</option>}
                  {assets.map((asset) => (
                    <option key={asset.id} value={String(asset.id)}>
                      {asset.name} ({asset.authorized ? 'VERIFIED' : 'UNVERIFIED'})
                    </option>
                  ))}
                </select>
              </label>

              <label className="text-xs text-[#9FB0C0]">
                2. Assessment Mode
                <select
                  aria-label="Assessment Mode"
                  value={effectiveMode}
                  onChange={(e) => setModeOverride(e.target.value as AssessmentMode)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                >
                  <option value="FULL">FULL (Black-box + White-box)</option>
                  <option value="BLACK_BOX">BLACK_BOX (Live App + API)</option>
                  <option value="WHITE_BOX">WHITE_BOX (Repo SAST + SCA)</option>
                </select>
              </label>

              <label className="text-xs text-[#9FB0C0]">
                3. Intensity Profile
                <select
                  aria-label="Assessment Intensity"
                  value={intensity}
                  onChange={(e) =>
                    setIntensity(e.target.value as 'BASIC' | 'STANDARD' | 'COMPREHENSIVE')
                  }
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                >
                  <option value="BASIC">BASIC (Fast smoke)</option>
                  <option value="STANDARD">STANDARD (Balanced limits)</option>
                  <option value="COMPREHENSIVE">COMPREHENSIVE (Deep suite)</option>
                </select>
              </label>

              <div className="flex items-end">
                <button
                  type="submit"
                  disabled={busy || !effectiveAssetId || missingRepoForWhiteBox}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded bg-[#A3E635] px-4 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" />
                  {busy ? 'Queuing...' : 'Launch Assessment'}
                </button>
              </div>
            </div>

            {selectedAsset && (
              <div className="space-y-1 font-mono text-[11px] text-[#8B98A5]">
                <p>
                  Target capabilities:{' '}
                  <span className="text-[#CBD5E1]">{selectedAsset.assetType}</span>
                  {selectedAsset.repositoryUrl ? (
                    <>
                      {' · '}
                      <span className="text-[#A3E635]">
                        Repo linked ({selectedAsset.repositoryUrl})
                      </span>
                    </>
                  ) : effectiveMode === 'WHITE_BOX' ? (
                    <span className="text-rose-300">
                      {' · '}Add a repositoryUrl on this asset to execute WHITE_BOX SAST/SCA scans.
                    </span>
                  ) : (
                    <span>
                      {' · '}No repositoryUrl attached (runs QA automation + OWASP ZAP / API
                      Security checks).
                    </span>
                  )}
                </p>
                {!selectedAsset.authorized && (
                  <p className="text-amber-300">
                    Pending verification: verify target ownership in Targets before launching.
                  </p>
                )}
              </div>
            )}

            <div className="rounded border border-[#1F2833] bg-[#10151B] p-3 space-y-3">
              <div className="grid gap-3 sm:grid-cols-3">
                <label className="text-xs text-[#9FB0C0]">
                  QA Browser Engine
                  <select
                    aria-label="QA Browser Engine"
                    value={uiEngine}
                    onChange={(e) => setUiEngine(e.target.value as 'PLAYWRIGHT' | 'SELENIUM' | 'BOTH')}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  >
                    <option value="PLAYWRIGHT">Playwright (Trace + HAR)</option>
                    <option value="SELENIUM">Selenium WebDriver</option>
                    <option value="BOTH">Both (Playwright + Selenium)</option>
                  </select>
                </label>

                <label className="text-xs text-[#9FB0C0]">
                  Sandbox Target
                  <select
                    aria-label="Execution Sandbox Target"
                    value={executionTarget}
                    onChange={(e) =>
                      setExecutionTarget(
                        e.target.value as
                          | 'CONTROL_PLANE_SANDBOX'
                          | 'EPHEMERAL_CONTAINER'
                          | 'SELF_HOSTED_AGENT',
                      )
                    }
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  >
                    <option value="CONTROL_PLANE_SANDBOX">Inline Scoped Sandbox</option>
                    <option value="EPHEMERAL_CONTAINER">Async Container Job Queue</option>
                    <option value="SELF_HOSTED_AGENT">Self-Hosted Runner Agent Queue</option>
                  </select>
                </label>

                <label className="text-xs text-[#9FB0C0]">
                  OpenAPI Spec URL / Path (optional)
                  <input
                    value={openApiSpecUrl}
                    onChange={(e) => setOpenApiSpecUrl(e.target.value)}
                    placeholder="/openapi.json or /v3/api-docs"
                    aria-label="OpenAPI Specification Path"
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-xs font-medium text-[#E6EDF3]">
                  <input
                    type="checkbox"
                    checked={fullAssessment}
                    onChange={(e) => setFullAssessment(e.target.checked)}
                  />
                  Full Application Assessment (All 10 QA + Cybersecurity Testing Categories)
                </label>
                <label className="flex items-center gap-2 text-xs text-[#CBD5E1]">
                  <input
                    type="checkbox"
                    checked={runApiMutations}
                    onChange={(e) => setRunApiMutations(e.target.checked)}
                  />
                  Enable OpenAPI Schema &amp; Safe API Mutation Testing
                </label>
              </div>

              {!fullAssessment && (
                <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
                  {TESTING_CATEGORIES.map((category) => (
                    <label
                      key={category}
                      className="flex items-center gap-1.5 rounded border border-[#1F2833] bg-[#0A0D10] px-2.5 py-1.5 text-[11px] text-[#CBD5E1]"
                    >
                      <input
                        type="checkbox"
                        checked={selectedCategories.includes(category)}
                        onChange={() => toggleCategory(category)}
                      />
                      <span>{category.replace(/_/g, ' ')}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
          </form>
        </Panel>
      )}

      <Panel
        title="Assessment Run History"
        subtitle={`Project ${projectKey || 'workspace'} · Click Monitor or trigger focused Retest`}
        actions={
          <select
            aria-label="Filter assessments by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 font-mono text-[11px] text-[#E6EDF3]"
          >
            <option value="ALL">ALL STATUSES</option>
            <option value="QUEUED">QUEUED</option>
            <option value="RUNNING">RUNNING</option>
            <option value="COMPLETED">COMPLETED</option>
            <option value="FAILED">FAILED</option>
          </select>
        }
      >
        {filteredRuns.length === 0 ? (
          <EmptyState
            title="No assessment runs found"
            description="Launch your first Full or targeted assessment above after verifying target ownership."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F2833] font-mono text-[10px] uppercase text-[#6E7B88]">
                  <th className="py-2 pr-3">Assessment ID</th>
                  <th className="py-2 pr-3">Target</th>
                  <th className="py-2 pr-3">Mode</th>
                  <th className="py-2 pr-3">Suites</th>
                  <th className="py-2 pr-3">Trigger</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2833]">
                {filteredRuns.map((run) => (
                  <tr key={run.id} className="hover:bg-[#10151B]">
                    <td className="py-2.5 pr-3 font-mono font-semibold text-[#E6EDF3]">
                      {run.assessmentKey}
                      {run.parentAssessmentKey && (
                        <span className="block text-[10px] font-normal text-[#8B98A5]">
                          Retest of {run.parentAssessmentKey}
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className="font-medium text-[#E6EDF3]">{run.assetName}</span>
                      <span className="block font-mono text-[10px] text-[#6E7B88]">
                        {run.targetUrl}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge label={run.mode} tone="violet" />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[#CBD5E1]">
                      {run.categories.length} / 10
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-[#9FB0C0]">
                      {run.triggerSource}
                    </td>
                    <td className="py-2.5 pr-3">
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
                      {typeof run.summary?.qaPassed === 'number' && (
                        <span className="mt-1 block font-mono text-[10px] text-[#8B98A5]">
                          {String(run.summary.qaPassed)} pass · {String(run.summary.qaFailed ?? 0)} fail
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {canRun && run.status === 'QUEUED' && run.mode !== 'WHITE_BOX' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void runQaOnAssessment(run.assessmentKey)}
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-2 py-1 text-[11px] font-medium text-cyan-300 hover:bg-cyan-500/20"
                          >
                            <Play className="h-3 w-3" /> Run QA
                          </button>
                        )}
                        {canRun && run.mode !== 'WHITE_BOX' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void runDastOnAssessment(run.assessmentKey)}
                            className="inline-flex items-center gap-1 rounded border border-violet-500/40 bg-violet-500/10 px-2 py-1 text-[11px] font-medium text-violet-300 hover:bg-violet-500/20"
                          >
                            <ShieldAlert className="h-3 w-3" /> Run DAST
                          </button>
                        )}
                        {canRun && run.repositoryUrl && run.mode !== 'BLACK_BOX' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void runSecurityOnAssessment(run.assessmentKey)}
                            className="inline-flex items-center gap-1 rounded border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-300 hover:bg-amber-500/20"
                          >
                            <ShieldAlert className="h-3 w-3" /> Run SAST/SCA
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => onInspectRun(run.assessmentKey)}
                          className="inline-flex items-center gap-1 rounded border border-[#2B3746] px-2 py-1 text-[11px] text-[#CBD5E1] hover:border-[#22D3EE]"
                        >
                          <Activity className="h-3 w-3 text-cyan-400" /> Monitor
                        </button>
                        {canRun && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleRetest(run.assessmentKey)}
                            className="inline-flex items-center gap-1 rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-2 py-1 text-[11px] font-medium text-[#A3E635] hover:bg-[#A3E635]/20"
                          >
                            <RefreshCw className="h-3 w-3" /> Re-test
                          </button>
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

      {assessments.length >= 2 && leftRun && rightRun && (
        <Panel
          title="Assessment Comparison & Regression Diff"
          subtitle="Side-by-side comparison of baseline vs latest or retest run"
          actions={<GitCompare className="h-4 w-4 text-violet-400" />}
        >
          <div className="mb-3 grid gap-3 sm:grid-cols-2">
            <select
              aria-label="Baseline Assessment Run"
              value={leftRun.assessmentKey}
              onChange={(e) => setCompareLeft(e.target.value)}
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            >
              {assessments.map((r) => (
                <option key={r.id} value={r.assessmentKey}>
                  Baseline: {r.assessmentKey} ({r.mode})
                </option>
              ))}
            </select>
            <select
              aria-label="Comparison Assessment Run"
              value={rightRun.assessmentKey}
              onChange={(e) => setCompareRight(e.target.value)}
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
            >
              {assessments.map((r) => (
                <option key={r.id} value={r.assessmentKey}>
                  Candidate: {r.assessmentKey} ({r.triggerSource})
                </option>
              ))}
            </select>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {[leftRun, rightRun].map((run, index) => (
              <div
                key={`${run.assessmentKey}-${index}`}
                className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 font-mono text-[11px]"
              >
                <p className="font-semibold text-[#A3E635]">{run.assessmentKey}</p>
                <p className="mt-1 text-[#CBD5E1]">
                  Target: {run.assetName} · Mode: {run.mode}
                </p>
                <p className="text-[#8B98A5]">
                  Suites: {run.categories.length} · Trigger: {run.triggerSource} · Status: {run.status}
                </p>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
