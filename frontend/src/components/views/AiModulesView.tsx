import { useEffect, useState } from 'react';
import { Bot, Database, Gauge, ShieldCheck } from 'lucide-react';
import {
  sentinelApi,
  TESTING_CATEGORIES,
  type AiProviderSummary,
  type AssessmentSummary,
  type AssetSummary,
  type PlatformModuleDescriptor,
  type VulnerabilitySummary,
} from '../../api/client';
import { EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface AiModulesViewProps {
  mode: 'rag' | 'agents' | 'score';
  token?: string;
  projectKey?: string;
  assets: AssetSummary[];
  assessments: AssessmentSummary[];
  vulnerabilities?: VulnerabilitySummary[];
  modules?: PlatformModuleDescriptor[];
}

export function AiModulesView({
  mode,
  token,
  projectKey,
  assets,
  assessments,
  vulnerabilities = [],
  modules = [],
}: AiModulesViewProps) {
  const [providers, setProviders] = useState<AiProviderSummary[]>([]);
  const [providerLoadError, setProviderLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (mode !== 'agents' || !token || !projectKey) {
      return;
    }
    let active = true;
    sentinelApi
      .listAiProviders(token, projectKey)
      .then((res) => {
        if (active) {
          setProviders(Array.isArray(res.providers) ? res.providers : []);
          setProviderLoadError(null);
        }
      })
      .catch(() => {
        if (active) {
          setProviders([]);
          setProviderLoadError('Unable to fetch live AI provider configuration from backend.');
        }
      });
    return () => {
      active = false;
    };
  }, [mode, projectKey, token]);

  const verifiedAssets = assets.filter((a) => a.authorized).length;
  const testedCategories = new Set(assessments.flatMap((a) => a.categories));
  const coveragePct = Math.round((testedCategories.size / TESTING_CATEGORIES.length) * 100);
  const authRatio = assets.length ? Math.round((verifiedAssets / assets.length) * 100) : 0;
  const aiVulns = vulnerabilities.filter((v) => v.scannerName === 'AI_LLM_SECURITY');
  const aiModule = modules.find((m) => m.id === 'ai-copilot');

  if (mode === 'rag') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              RAG Security Boundaries
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Tracks real HTTP/API AI security scanner results (<code>AI_LLM_SECURITY</code>) without
              fabricating vector store telemetry.
            </p>
          </div>
          <StatusBadge label="NO LIVE VECTOR CONNECTOR" tone="amber" />
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            title="RAG & Vector Store Connector Status"
            subtitle="Direct embedding/vector index inspection requires an explicit read connector"
            actions={<Database className="h-4 w-4 text-amber-400" />}
          >
            <EmptyState
              title="Vector Database Inspection Not Configured"
              description="SentinelX does not inspect internal vector DB indexes or embeddings in this workspace. Run a Black-Box or Full assessment to execute live HTTP AI/LLM prompt & endpoint checks."
            />
          </Panel>

          <Panel
            title={`Persisted AI_LLM_SECURITY Findings (${aiVulns.length})`}
            subtitle={`Project ${projectKey || 'none'} live scanner results`}
          >
            {aiVulns.length === 0 ? (
              <EmptyState
                title="No AI / RAG vulnerabilities recorded yet"
                description="Execute a Black-Box assessment against an authorized AI/LLM endpoint to inspect real findings here."
              />
            ) : (
              <div className="space-y-2 text-xs">
                {aiVulns.map((v) => (
                  <div
                    key={v.id}
                    className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-3 py-2"
                  >
                    <span className="truncate font-medium text-[#E6EDF3]">{v.title}</span>
                    <StatusBadge
                      label={v.severity}
                      tone={v.severity === 'CRITICAL' || v.severity === 'HIGH' ? 'red' : 'amber'}
                    />
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>
    );
  }

  if (mode === 'agents') {
    const configuredProviders = providers.filter((p) => p.configured).length;
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              AI Agent &amp; LLM Provider Runtime
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Live provider configuration status and runtime enforcement posture reported by the
              Control Plane &amp; Python Worker.
            </p>
          </div>
          <StatusBadge
            label={
              providers.length > 0
                ? `${configuredProviders}/${providers.length} PROVIDERS CONFIGURED`
                : 'PROVIDER STATUS UNAVAILABLE'
            }
            tone={configuredProviders > 0 ? 'lime' : 'amber'}
          />
        </div>

        <Panel
          title="Runtime Control Guardrails & Subsystem Status"
          subtitle="Reflects actual Control Plane module state rather than static capability claims"
          actions={<Bot className="h-4 w-4 text-violet-400" />}
        >
          <div className="grid gap-3 text-xs sm:grid-cols-3">
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">AI Copilot Subsystem</p>
              <p className="mt-1 font-mono font-semibold text-[#E6EDF3]">
                {aiModule?.status ?? 'UNKNOWN'}
              </p>
              <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                {aiModule?.runtime ?? 'Python worker engine telemetry'}
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Scope Validation</p>
              <p className="mt-1 font-mono font-semibold text-[#A3E635]">
                AllowlistGuard + TargetScopeService
              </p>
              <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                HTTP target probes fail closed unless asset is authorized
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Human Approval Gate</p>
              <p className="mt-1 font-mono font-semibold text-cyan-300">
                Test Gen PENDING_REVIEW
              </p>
              <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                AI-generated specs require manual review before promotion
              </p>
            </div>
          </div>
        </Panel>

        <Panel
          title={`Live AI Provider Readiness (${providers.length})`}
          subtitle="Queried directly from /api/v1/projects/{key}/ai/providers"
          actions={<StatusBadge label={`${configuredProviders} CONFIGURED`} tone={configuredProviders > 0 ? 'lime' : 'amber'} />}
        >
          {providerLoadError && (
            <p className="font-mono text-xs text-amber-300">{providerLoadError}</p>
          )}
          {providers.length === 0 && !providerLoadError ? (
            <EmptyState
              title="No provider catalog returned"
              description="Ensure the backend Control Plane and Python worker are running to inspect configured AI keys."
            />
          ) : (
            <div className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-3">
              {providers.map((item) => (
                <div key={item.providerId} className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="font-semibold text-[#F8FAFC]">{item.displayName}</span>
                    <StatusBadge
                      label={item.configured ? 'CONFIGURED' : 'NOT CONFIGURED'}
                      tone={item.configured ? 'lime' : 'neutral'}
                    />
                  </div>
                  <p className="mt-1 font-mono text-[10px] text-[#A3E635]">
                    {item.envVars.join(' / ')} · {item.costTier}
                  </p>
                  <p className="mt-1 text-[11px] text-[#8B98A5]">
                    Model: {item.model} · {item.freeQuotaNote}
                  </p>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Security Score Engine &amp; Attack Coverage Map
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Transparent distinction between verification coverage and runtime security posture.
            Passing coverage never implies zero vulnerabilities.
          </p>
        </div>
        <StatusBadge label={`${coveragePct}% CATEGORY COVERAGE`} tone="lime" />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel
          title="Coverage Score Formula"
          subtitle="Computed deterministically from verified targets & active assessments"
          actions={<Gauge className="h-4 w-4 text-[#A3E635]" />}
        >
          <div className="space-y-3 text-xs">
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Target Allowlist Coverage</p>
              <p className="mt-1 font-mono text-2xl font-bold text-[#A3E635]">{authRatio}%</p>
              <p className="text-[11px] text-[#8B98A5]">
                {verifiedAssets} of {assets.length} targets verified/authorized
              </p>
            </div>
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="text-[10px] uppercase text-[#6E7B88]">Assessment Suite Breadth</p>
              <p className="mt-1 font-mono text-2xl font-bold text-cyan-400">{coveragePct}%</p>
              <p className="text-[11px] text-[#8B98A5]">
                {testedCategories.size} of {TESTING_CATEGORIES.length} canonical categories scheduled
              </p>
            </div>
            <p className="flex items-start gap-1.5 text-[11px] text-[#8B98A5]">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#A3E635]" />
              <span>
                Severity-weighted finding deductions join this coverage score alongside active
                SAST/SCA, DAST, and AI risk scoring telemetry.
              </span>
            </p>
          </div>
        </Panel>

        <Panel
          title="Attack & QA Coverage Map (All 10 Suites)"
          subtitle="Green = Queued/Covered in active project assessments"
          className="lg:col-span-2"
        >
          <div className="grid gap-2 sm:grid-cols-2">
            {TESTING_CATEGORIES.map((category) => {
              const covered = testedCategories.has(category);
              return (
                <div
                  key={category}
                  className={`flex items-center justify-between rounded border px-3 py-2 text-xs ${
                    covered
                      ? 'border-[#A3E635]/40 bg-[#A3E635]/10 text-[#F8FAFC]'
                      : 'border-[#1F2833] bg-[#10151B] text-[#8B98A5]'
                  }`}
                >
                  <span className="font-mono text-[11px]">{category}</span>
                  <StatusBadge
                    label={covered ? 'QUEUED' : 'UNTESTED'}
                    tone={covered ? 'lime' : 'neutral'}
                  />
                </div>
              );
            })}
          </div>
        </Panel>
      </div>
    </div>
  );
}
