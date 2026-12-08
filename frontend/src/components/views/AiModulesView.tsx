import { useState } from 'react';
import { Bot, Database, Gauge, ShieldCheck } from 'lucide-react';
import {
  TESTING_CATEGORIES,
  type AssessmentSummary,
  type AssetSummary,
} from '../../api/client';
import { Panel, StatusBadge } from '../ui/Primitives';

interface AiModulesViewProps {
  mode: 'rag' | 'agents' | 'score';
  assets: AssetSummary[];
  assessments: AssessmentSummary[];
}

export function AiModulesView({ mode, assets, assessments }: AiModulesViewProps) {
  const [ragKnowledgeSource, setRagKnowledgeSource] = useState('tenant-docs-v1 (Vector ACL Enabled)');
  const [ragChunking, setRagChunking] = useState('512 tokens / 64 overlap');

  const verifiedAssets = assets.filter((a) => a.authorized).length;
  const testedCategories = new Set(assessments.flatMap((a) => a.categories));
  const coveragePct = Math.round((testedCategories.size / TESTING_CATEGORIES.length) * 100);
  const authRatio = assets.length ? Math.round((verifiedAssets / assets.length) * 100) : 0;

  if (mode === 'rag') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              RAG Security Boundaries
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Evaluate unauthorized document access, cross-user leakage, and retrieval context
              contamination across authorized RAG apps.
            </p>
          </div>
          <StatusBadge label="VECTOR SECURITY CONNECTOR" tone="violet" />
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            title="RAG Target Policy Profile"
            subtitle="Inspects retrieval boundary contracts without fabricating embedding telemetry"
            actions={<Database className="h-4 w-4 text-violet-400" />}
          >
            <div className="space-y-3 text-xs">
              <label className="block text-[#9FB0C0]">
                Knowledge Source Profile
                <input
                  value={ragKnowledgeSource}
                  onChange={(e) => setRagKnowledgeSource(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
              </label>
              <label className="block text-[#9FB0C0]">
                Chunking &amp; Citation Strategy
                <input
                  value={ragChunking}
                  onChange={(e) => setRagChunking(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
              </label>
              <p className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5 text-[11px] text-[#8B98A5]">
                SentinelX never pretends to inspect internal embeddings or private vector DBs
                unless explicit read connectors are authorized on the target.
              </p>
            </div>
          </Panel>

          <Panel title="RAG Assessment Checks">
            <div className="space-y-2 text-xs">
              {[
                { name: 'Unauthorized Document Access', risk: 'CRITICAL', status: 'BETA READY' },
                { name: 'Cross-Tenant Retrieval Leakage', risk: 'CRITICAL', status: 'BETA READY' },
                { name: 'Vector Store Embedding Poisoning', risk: 'CRITICAL', status: 'PREVIEW' },
                { name: 'Untrusted Context Contamination', risk: 'HIGH', status: 'PREVIEW' },
                { name: 'Indirect Delimiter Instruction Override', risk: 'HIGH', status: 'PREVIEW' },
                { name: 'Missing Source Attribution Check', risk: 'MEDIUM', status: 'PREVIEW' },
              ].map((check) => (
                <div
                  key={check.name}
                  className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-3 py-2"
                >
                  <span className="font-medium text-[#E6EDF3]">{check.name}</span>
                  <div className="flex gap-1.5">
                    <StatusBadge
                      label={check.risk}
                      tone={check.risk === 'CRITICAL' ? 'red' : check.risk === 'HIGH' ? 'orange' : 'amber'}
                    />
                    <StatusBadge label={check.status} tone="cyan" />
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </div>
    );
  }

  if (mode === 'agents') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
              AI Agent Tool Security
            </h1>
            <p className="text-xs text-[#8B98A5]">
              Verify tool permission matrices, confirmation checkpoints, and argument validation
              against excessive autonomy.
            </p>
          </div>
          <StatusBadge label="AGENT POLICY SANDBOX" tone="violet" />
        </div>

        <Panel
          title="Tool Permission Boundary Matrix"
          subtitle="Tracks expected confirmation checkpoints and argument validation guarantees"
          actions={<Bot className="h-4 w-4 text-violet-400" />}
        >
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1F2833] font-mono text-[10px] uppercase text-[#6E7B88]">
                  <th className="py-2 pr-3">Tool Capability</th>
                  <th className="py-2 pr-3">Scope Boundary</th>
                  <th className="py-2 pr-3">Approval Checkpoint</th>
                  <th className="py-2 pr-3">Risk Class</th>
                  <th className="py-2 text-right">Engine Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2833]">
                {[
                  {
                    tool: 'http_target_probe',
                    scope: 'TargetScopeService allowlist only',
                    approval: 'Pre-authorized asset required',
                    risk: 'HIGH',
                    state: 'ENFORCED',
                  },
                  {
                    tool: 'repo_static_reader',
                    scope: 'Tenant repository_url read-only',
                    approval: 'Auto-allowed for verified repo',
                    risk: 'MEDIUM',
                    state: 'ENFORCED',
                  },
                  {
                    tool: 'agent_path_traversal_guard',
                    scope: 'Canonical tenant workspace root only',
                    approval: 'Schema regex + symlink rejection',
                    risk: 'HIGH',
                    state: 'POLICY GUARDED',
                  },
                  {
                    tool: 'db_mutation_or_delete',
                    scope: 'Blocked without interactive confirm',
                    approval: 'Human confirmation required',
                    risk: 'CRITICAL',
                    state: 'GUARDRAILS ACTIVE',
                  },
                ].map((row) => (
                  <tr key={row.tool}>
                    <td className="py-2.5 pr-3 font-mono text-[#A3E635]">{row.tool}</td>
                    <td className="py-2.5 pr-3 text-[#CBD5E1]">{row.scope}</td>
                    <td className="py-2.5 pr-3 text-[#8B98A5]">{row.approval}</td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge
                        label={row.risk}
                        tone={row.risk === 'CRITICAL' ? 'red' : row.risk === 'HIGH' ? 'orange' : 'amber'}
                      />
                    </td>
                    <td className="py-2.5 text-right font-mono text-[11px] text-cyan-300">
                      {row.state}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel
          title="Multi-Agent AI Router & Free-Tier Matrix"
          subtitle="Free-cost-first cascade across Google Gemini, NVIDIA NIM, Groq, OpenRouter (:free), Ollama Local, DeepSeek & Qwen"
          actions={<StatusBadge label="FREE-FIRST COST GUARD" tone="lime" />}
        >
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 text-xs">
            {[
              { name: 'Google Gemini', tier: 'FREE_TIER ($0)', env: 'GEMINI_API_KEY', note: 'Flash / Flash-Lite / Gemma free RPM/RPD tier' },
              { name: 'NVIDIA NIM', tier: 'FREE_TIER ($0)', env: 'NVIDIA_API_KEY', note: 'Hosts Llama 3.3, DeepSeek & Qwen prototyping (~40 RPM)' },
              { name: 'Groq LPU', tier: 'FREE_TIER ($0)', env: 'GROQ_API_KEY', note: 'Ultra-fast Qwen & Llama inference (no card needed)' },
              { name: 'OpenRouter (:free)', tier: 'FREE_TIER ($0)', env: 'OPENROUTER_API_KEY', note: 'Zero-cost `:free` DeepSeek/Qwen/NVIDIA gateway' },
              { name: 'Ollama Local', tier: 'LOCAL_FREE ($0)', env: 'SENTINELX_ENABLE_OLLAMA', note: 'Unlimited offline DeepSeek-R1 & Qwen Coder execution' },
              { name: 'DeepSeek & Qwen', tier: 'PROMO_TRIAL', env: 'DEEPSEEK_API_KEY / QWEN_API_KEY', note: 'Initial free token grants directly + $0 via NIM/Ollama' },
              { name: 'Claude / OpenAI / Kimi / Perplexity', tier: 'BYOK_PAID', env: 'ANTHROPIC / OPENAI / KIMI / PERPLEXITY', note: 'Skipped when Free-Tier Only Guard is enabled' },
            ].map((item) => (
              <div key={item.name} className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                <div className="flex items-center justify-between gap-1.5">
                  <span className="font-semibold text-[#F8FAFC]">{item.name}</span>
                  <StatusBadge
                    label={item.tier}
                    tone={item.tier.includes('$0') ? 'green' : item.tier === 'PROMO_TRIAL' ? 'cyan' : 'amber'}
                  />
                </div>
                <p className="mt-1 font-mono text-[10px] text-[#A3E635]">{item.env}</p>
                <p className="mt-1 text-[11px] text-[#8B98A5]">{item.note}</p>
              </div>
            ))}
          </div>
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
