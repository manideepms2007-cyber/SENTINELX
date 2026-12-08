import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  FlaskConical,
  GitBranch,
  RefreshCw,
  Send,
  ShieldAlert,
  Sparkles,
  Wrench,
  X,
  Zap,
} from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AiChatResponse,
  type AiFixCodeResponse,
  type AiGenerateTestsResponse,
  type AiOptimizeCodeResponse,
  type AiProviderSummary,
  type AiRootCauseResponse,
  type AiThreatAnalyzeResponse,
  type BugReportSummary,
  type GeneratedTestSpecSummary,
  type VulnerabilitySummary,
} from '../../api/client';
import { CodeViewer, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface AiCopilotViewProps {
  token: string;
  projectKey: string;
  vulnerabilities: VulnerabilitySummary[];
  bugs: BugReportSummary[];
  initialTab?: 'chat' | 'threats' | 'fix' | 'optimize' | 'rca' | 'testgen';
  preselectedVulnerabilityId?: number | null;
  onGoToRetest: () => void;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

interface ChatTranscriptEntry {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  meta?: AiChatResponse;
}

const DEFAULT_FIX_SAMPLE = `def load_user_input(expr, cursor, name):
    parsed = eval(expr)
    cursor.execute(f"SELECT * FROM accounts WHERE name = '{name}'")
    return parsed`;

const DEFAULT_OPTIMIZE_SAMPLE = `import re

def summarize_logs(rows):
    report = ""
    for i in range(len(rows)):
        if re.search("ERROR", rows[i]):
            report += rows[i]
    return report`;

export function AiCopilotView({
  token,
  projectKey,
  vulnerabilities,
  bugs,
  initialTab = 'chat',
  preselectedVulnerabilityId = null,
  onGoToRetest,
  onStatus,
  onError,
}: AiCopilotViewProps) {
  const preselectedVuln = preselectedVulnerabilityId
    ? vulnerabilities.find((v) => v.id === preselectedVulnerabilityId)
    : vulnerabilities[0];

  const [activeTab, setActiveTab] = useState<'chat' | 'threats' | 'fix' | 'optimize' | 'rca' | 'testgen'>(
    initialTab,
  );
  const [busy, setBusy] = useState(false);

  // Chatbot state
  const [chatInput, setChatInput] = useState('');
  const [chatVulnId, setChatVulnId] = useState<string>(
    preselectedVuln ? String(preselectedVuln.id) : '',
  );
  const [chatAttachCode, setChatAttachCode] = useState(false);
  const [chatCode, setChatCode] = useState(preselectedVuln?.codeSnippet ?? DEFAULT_FIX_SAMPLE);
  const [chatMessages, setChatMessages] = useState<ChatTranscriptEntry[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content: `Connected to workspace project ${projectKey || 'none'}. Ask me to analyze active security threats, fix vulnerable code at its exact error line, or optimize slow loops and SQL queries.`,
    },
  ]);

  // Threat analyzer state
  const [threatCode, setThreatCode] = useState('');
  const [threatResult, setThreatResult] = useState<AiThreatAnalyzeResponse | null>(null);

  // Error-line code fixer state
  const [fixVulnId, setFixVulnId] = useState<string>(
    preselectedVuln ? String(preselectedVuln.id) : '',
  );
  const [fixCodeText, setFixCodeText] = useState(
    preselectedVuln?.codeSnippet ?? DEFAULT_FIX_SAMPLE,
  );
  const [fixLanguage, setFixLanguage] = useState('auto');
  const [fixFilePath, setFixFilePath] = useState(preselectedVuln?.filePath ?? 'src/app.py');
  const [fixLineNumber, setFixLineNumber] = useState<number>(
    preselectedVuln?.lineNumber ?? 2,
  );
  const [fixResult, setFixResult] = useState<AiFixCodeResponse | null>(null);
  const [copiedFix, setCopiedFix] = useState(false);

  // Code optimizer state
  const [optCodeText, setOptCodeText] = useState(DEFAULT_OPTIMIZE_SAMPLE);
  const [optLanguage, setOptLanguage] = useState('auto');
  const [optFilePath, setOptFilePath] = useState('worker.py');
  const [optResult, setOptResult] = useState<AiOptimizeCodeResponse | null>(null);
  const [copiedOpt, setCopiedOpt] = useState(false);

  // Root-Cause Analyzer state
  const [rcaLogsText, setRcaLogsText] = useState('');
  const [rcaResult, setRcaResult] = useState<AiRootCauseResponse | null>(null);

  // AI Test Case Generator state
  const [genPromptInput, setGenPromptInput] = useState('');
  const [genResult, setGenResult] = useState<AiGenerateTestsResponse | null>(null);
  const [savedSpecs, setSavedSpecs] = useState<GeneratedTestSpecSummary[]>([]);

  // Multi-Agent Free-First Routing State
  const [providers, setProviders] = useState<AiProviderSummary[]>([]);
  const [preferredProvider, setPreferredProvider] = useState('auto');
  const [freeOnly, setFreeOnly] = useState(true);

  useEffect(() => {
    if (!projectKey) return;
    let active = true;
    sentinelApi
      .listAiProviders(token, projectKey)
      .then((catalog) => {
        if (active && Array.isArray(catalog.providers)) {
          setProviders(catalog.providers);
        }
      })
      .catch(() => {
        // Keep deterministic offline/builtin selection cleanly if catalog is unavailable.
      });
    return () => {
      active = false;
    };
  }, [projectKey, token]);

  function extractError(err: unknown, fallback: string): string {
    return err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : fallback;
  }

  function handleSelectFixFinding(rawId: string) {
    setFixVulnId(rawId);
    const chosen = vulnerabilities.find((v) => String(v.id) === rawId);
    if (chosen) {
      if (chosen.codeSnippet) setFixCodeText(chosen.codeSnippet);
      if (chosen.filePath) setFixFilePath(chosen.filePath);
      if (chosen.lineNumber) setFixLineNumber(chosen.lineNumber);
    }
  }

  async function runThreatAnalysis() {
    if (!projectKey) return;
    setBusy(true);
    try {
      const res = await sentinelApi.analyzeAiThreats(token, projectKey, {
        codeSnippet: threatCode.trim() || undefined,
      });
      setThreatResult(res);
      onStatus(
        `AI Threat Intelligence scored ${projectKey}: ${res.riskScore}/100 (${res.riskLevel}) across ${res.threats.length} prioritized threat(s).`,
      );
    } catch (err) {
      onError(extractError(err, 'AI threat analysis failed'));
    } finally {
      setBusy(false);
    }
  }

  async function runFixCode(event?: FormEvent) {
    event?.preventDefault();
    if (!projectKey) return;
    setBusy(true);
    try {
      const chosenId = fixVulnId ? Number(fixVulnId) : undefined;
      const res = await sentinelApi.fixCodeWithAi(token, projectKey, {
        vulnerabilityId: chosenId,
        code: fixCodeText,
        language: fixLanguage,
        filePath: fixFilePath.trim() || undefined,
        lineNumber: fixLineNumber > 0 ? fixLineNumber : undefined,
      });
      setFixResult(res);
      onStatus(`AI Code Fix generated at line ${res.errorLineNumber} (${res.language}).`);
    } catch (err) {
      onError(extractError(err, 'AI code fix failed'));
    } finally {
      setBusy(false);
    }
  }

  async function runOptimizeCode(event: FormEvent) {
    event.preventDefault();
    if (!projectKey || !optCodeText.trim()) return;
    setBusy(true);
    try {
      const res = await sentinelApi.optimizeCodeWithAi(token, projectKey, {
        code: optCodeText,
        language: optLanguage,
        filePath: optFilePath.trim() || undefined,
      });
      setOptResult(res);
      onStatus(
        `AI Optimizer analyzed ${res.language}: ${res.optimizationsCount} optimization(s) proposed.`,
      );
    } catch (err) {
      onError(extractError(err, 'AI code optimization failed'));
    } finally {
      setBusy(false);
    }
  }

  async function runRootCauseAnalysis() {
    if (!projectKey) return;
    setBusy(true);
    try {
      const logLines = rcaLogsText
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      const res = await sentinelApi.analyzeAiRootCause(token, projectKey, {
        logs: logLines.length > 0 ? logLines : undefined,
      });
      setRcaResult(res);
      onStatus(
        `Evidence-grounded RCA finished (${res.primaryCategory} · faithfulness ${(res.faithfulnessScore * 100).toFixed(0)}%).`,
      );
    } catch (err) {
      onError(extractError(err, 'AI root-cause analysis failed'));
    } finally {
      setBusy(false);
    }
  }

  async function runGenerateTests() {
    if (!projectKey) return;
    setBusy(true);
    try {
      const candidatePrompts = genPromptInput
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      const res = await sentinelApi.generateAiTests(token, projectKey, {
        candidatePrompts: candidatePrompts.length > 0 ? candidatePrompts : undefined,
        maxCases: 8,
      });
      setGenResult(res);
      const allSpecs = await sentinelApi.listAiGeneratedTests(token, projectKey);
      setSavedSpecs(allSpecs);
      onStatus(
        `Generated ${res.generatedCount} test spec(s) for human review (duplicates skipped: ${res.skippedDuplicateCount}, destructive blocked: ${res.skippedDestructiveCount}).`,
      );
    } catch (err) {
      onError(extractError(err, 'AI test generation failed'));
    } finally {
      setBusy(false);
    }
  }

  async function handleReviewGeneratedSpec(specId: number, decision: 'APPROVED' | 'REJECTED') {
    if (!projectKey) return;
    setBusy(true);
    try {
      const updated = await sentinelApi.reviewAiGeneratedTest(token, projectKey, specId, decision);
      setSavedSpecs((prev) => prev.map((sp) => (sp.id === updated.id ? updated : sp)));
      if (genResult) {
        setGenResult({
          ...genResult,
          testCases: genResult.testCases.map((sp) => (sp.id === updated.id ? updated : sp)),
        });
      }
      onStatus(
        decision === 'APPROVED'
          ? `Approved spec ${updated.specKey} and promoted to QA Test Library.`
          : `Marked spec ${updated.specKey} as REJECTED.`,
      );
    } catch (err) {
      onError(extractError(err, 'Unable to update generated test review status'));
    } finally {
      setBusy(false);
    }
  }

  async function sendChatPrompt(textOverride?: string) {
    const prompt = (textOverride ?? chatInput).trim();
    if (!projectKey || !prompt) return;
    setChatMessages((prev) => [
      ...prev,
      {
        id: `u-${prev.length + 1}`,
        role: 'user',
        content: prompt,
      },
    ]);
    if (!textOverride) setChatInput('');
    setBusy(true);
    try {
      const res = await sentinelApi.chatWithAiCopilot(token, projectKey, {
        message: prompt,
        vulnerabilityId: chatVulnId ? Number(chatVulnId) : undefined,
        codeSnippet: chatAttachCode || prompt.toLowerCase().includes('fix') || prompt.toLowerCase().includes('optimiz')
          ? chatCode
          : undefined,
        language: 'auto',
        history: chatMessages.slice(-6).map((m) => ({ role: m.role, content: m.content })),
        preferredProvider,
        freeOnly,
      });
      setChatMessages((prev) => [
        ...prev,
        {
          id: `a-${prev.length + 1}`,
          role: 'assistant',
          content: res.reply,
          meta: res,
        },
      ]);
      onStatus(`AI Copilot replied (${res.intent} · ${res.mode}).`);
    } catch (err) {
      onError(extractError(err, 'AI Copilot chat failed'));
    } finally {
      setBusy(false);
    }
  }

  async function copyText(text: string, which: 'fix' | 'opt') {
    try {
      await navigator.clipboard.writeText(text);
      if (which === 'fix') {
        setCopiedFix(true);
        setTimeout(() => setCopiedFix(false), 1800);
      } else {
        setCopiedOpt(true);
        setTimeout(() => setCopiedOpt(false), 1800);
      }
      onStatus('Copied AI code output to clipboard.');
    } catch {
      onError('Clipboard write blocked by browser permissions.');
    }
  }

  if (!projectKey) {
    return (
      <EmptyState
        title="Select or create a project first"
        description="SentinelX AI Security Copilot scopes Threat Analysis, Chatbot, Code Fixes, and Optimization strictly to an authorized project."
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            SentinelX AI Copilot — Threats, Chatbot, Auto-Fix &amp; Optimizer
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Project <span className="font-mono text-[#A3E635]">{projectKey}</span> ·{' '}
            {vulnerabilities.length} vulnerabilities · {bugs.length} QA defects · Verify patches
            before production deployment
          </p>
        </div>
        <div className="inline-flex flex-wrap rounded border border-[#1F2833] bg-[#0A0D10] p-0.5 text-xs">
          {[
            { id: 'chat' as const, label: 'AI Chatbot', icon: Bot },
            { id: 'threats' as const, label: 'AI Threat Intel', icon: ShieldAlert },
            { id: 'rca' as const, label: 'Root-Cause Analyzer', icon: GitBranch },
            { id: 'testgen' as const, label: 'AI Test Generator', icon: FlaskConical },
            { id: 'fix' as const, label: 'Fix Code at Error', icon: Wrench },
            { id: 'optimize' as const, label: 'Optimize Code', icon: Zap },
          ].map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-medium ${
                  activeTab === tab.id
                    ? 'bg-[#1B232D] text-[#A3E635]'
                    : 'text-[#8B98A5] hover:text-[#E6EDF3]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {activeTab === 'chat' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title="Interactive Security & QA Chatbot"
            subtitle="Grounded strictly in project vulnerabilities, QA defects, and attached code context"
            className="lg:col-span-8"
            actions={<StatusBadge label="SCOPED AI COPILOT" tone="violet" />}
          >
            <div className="space-y-3">
              <div className="max-h-96 space-y-3 overflow-y-auto rounded border border-[#1F2833] bg-[#0A0D10] p-3 text-xs">
                {chatMessages.map((msg) => (
                  <div
                    key={msg.id}
                    className={`rounded border p-3 ${
                      msg.role === 'user'
                        ? 'ml-8 border-[#2B3746] bg-[#151B22] text-[#F8FAFC]'
                        : 'mr-4 border-violet-500/30 bg-violet-950/15 text-[#CBD5E1]'
                    }`}
                  >
                    <div className="mb-1 flex items-center justify-between gap-2 text-[10px] font-mono uppercase">
                      <span className={msg.role === 'user' ? 'text-cyan-300' : 'text-[#A3E635]'}>
                        {msg.role === 'user' ? 'Developer Prompt' : 'SentinelX AI Copilot'}
                      </span>
                      {msg.meta && (
                        <div className="flex flex-wrap gap-1">
                          <StatusBadge label={msg.meta.intent} tone="cyan" />
                          {msg.meta.agentProvider && (
                            <StatusBadge
                              label={`${msg.meta.agentProvider.toUpperCase()} (${msg.meta.agentCostTier ?? 'FREE'})`}
                              tone={msg.meta.agentCostTier === 'BYOK_PAID' ? 'amber' : 'green'}
                            />
                          )}
                          {msg.meta.referencedIds.map((ref) => (
                            <StatusBadge key={ref} label={ref} tone="lime" />
                          ))}
                        </div>
                      )}
                    </div>
                    <p className="whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                    {msg.meta?.codeFix && (
                      <div className="mt-3 space-y-2 border-t border-violet-500/20 pt-2">
                        <CodeViewer
                          title={`fixed://${msg.meta.codeFix.filePath ?? 'snippet'}:${msg.meta.codeFix.errorLineNumber}`}
                          code={msg.meta.codeFix.fixedCode}
                        />
                        <CodeViewer
                          title="unified-diff.patch"
                          code={msg.meta.codeFix.unifiedDiff}
                        />
                      </div>
                    )}
                    {msg.meta?.optimization && (
                      <div className="mt-3 space-y-2 border-t border-violet-500/20 pt-2">
                        <CodeViewer
                          title={`optimized.${msg.meta.optimization.language}`}
                          code={msg.meta.optimization.optimizedCode}
                        />
                      </div>
                    )}
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap gap-1.5">
                {[
                  'Analyze root causes across failed checks and vulnerabilities',
                  'Generate human-reviewed regression tests for this project',
                  'Analyze all security threats in this project',
                  'Fix the vulnerability at the exact error line',
                  'Optimize this code for complexity and speed',
                ].map((quick) => (
                  <button
                    key={quick}
                    type="button"
                    disabled={busy}
                    onClick={() => void sendChatPrompt(quick)}
                    className="rounded border border-[#2B3746] bg-[#10151B] px-2.5 py-1 text-[11px] text-[#9FB0C0] hover:border-[#A3E635] hover:text-[#F8FAFC]"
                  >
                    {quick}
                  </button>
                ))}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void sendChatPrompt();
                }}
                className="flex gap-2"
              >
                <input
                  aria-label="Ask SentinelX AI Copilot"
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder="Ask about security threats, explain a vulnerability, fix code line, or optimize performance..."
                  className="flex-1 rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-2 text-xs text-[#E6EDF3]"
                />
                <button
                  type="submit"
                  disabled={busy || !chatInput.trim()}
                  className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3.5 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
                >
                  <Send className="h-3.5 w-3.5" />
                  {busy ? 'Thinking...' : 'Ask AI'}
                </button>
              </form>
            </div>
          </Panel>

          <Panel
            title="Copilot Context Attachment"
            subtitle="Ground responses in a finding or code snippet"
            className="lg:col-span-4"
            actions={<Sparkles className="h-4 w-4 text-[#A3E635]" />}
          >
            <div className="space-y-3 text-xs">
              <label className="block text-[#9FB0C0]">
                AI Agent Router (Free-Cost First)
                <select
                  aria-label="Select AI agent provider"
                  value={preferredProvider}
                  onChange={(e) => setPreferredProvider(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  <option value="auto">Auto Cascade (Free-First -&gt; Builtin)</option>
                  {(providers.length > 0
                    ? providers
                    : [
                        { providerId: 'gemini', displayName: 'Google Gemini (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'gemini-2.0-flash', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'nvidia', displayName: 'NVIDIA NIM (Free Prototyping)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'meta/llama-3.3-70b-instruct', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'groq', displayName: 'Groq LPU (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'llama-3.3-70b-versatile', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openrouter', displayName: 'OpenRouter (:free Gateway)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'deepseek/deepseek-chat-v3-0324:free', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'ollama', displayName: 'Ollama Local ($0 Offline)', costTier: 'LOCAL_FREE', freeTier: true, configured: false, model: 'qwen2.5-coder:7b', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'deepseek', displayName: 'DeepSeek Direct', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'deepseek-chat', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'qwen', displayName: 'Alibaba Qwen (DashScope)', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'qwen-plus', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'kimi', displayName: 'Moonshot Kimi (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'kimi-k2-0711-preview', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'perplexity', displayName: 'Perplexity Sonar (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'sonar', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'claude', displayName: 'Anthropic Claude (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'claude-3-5-sonnet-latest', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openai', displayName: 'OpenAI / Custom Gateway', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'gpt-4o-mini', envVars: [], freeQuotaNote: '', signupUrl: '' },
                      ]
                  ).map((prov) => (
                    <option key={prov.providerId} value={prov.providerId}>
                      {prov.displayName} [{prov.costTier}
                      {prov.configured ? ' · READY' : ''}]
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-2 text-[#CBD5E1]">
                <input
                  type="checkbox"
                  checked={freeOnly}
                  onChange={(e) => setFreeOnly(e.target.checked)}
                />
                <span>Enforce Free-Tier Only Guard ($0 Cost)</span>
              </label>

              <label className="block text-[#9FB0C0]">
                Focus Persisted Finding (Optional)
                <select
                  aria-label="Focus finding for AI chat"
                  value={chatVulnId}
                  onChange={(e) => {
                    setChatVulnId(e.target.value);
                    const found = vulnerabilities.find((v) => String(v.id) === e.target.value);
                    if (found?.codeSnippet) {
                      setChatCode(found.codeSnippet);
                      setChatAttachCode(true);
                    }
                  }}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  <option value="">All project findings ({vulnerabilities.length})</option>
                  {vulnerabilities.map((v) => (
                    <option key={v.id} value={String(v.id)}>
                      [{v.severity}] #{v.id} · {v.title.slice(0, 48)}
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-2 text-[#CBD5E1]">
                <input
                  type="checkbox"
                  checked={chatAttachCode}
                  onChange={(e) => setChatAttachCode(e.target.checked)}
                />
                Attach code snippet for AI fix / optimization
              </label>

              <textarea
                aria-label="Copilot attached code snippet"
                rows={7}
                value={chatCode}
                onChange={(e) => setChatCode(e.target.value)}
                className="w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2 font-mono text-[11px] text-[#E6EDF3]"
              />
            </div>
          </Panel>
        </div>
      )}

      {activeTab === 'threats' && (
        <div className="space-y-4">
          <Panel
            title="AI Security Threat Analyzer"
            subtitle="Correlates vulnerabilities, exposed credentials, API gaps, and QA defects into prioritized attack chains"
            actions={
              <button
                type="button"
                disabled={busy}
                onClick={() => void runThreatAnalysis()}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                {busy ? 'Analyzing...' : 'Run AI Threat Analysis'}
              </button>
            }
          >
            <div className="space-y-3 text-xs">
              <label className="block text-[#9FB0C0]">
                AI Agent Router (Free-Cost First)
                <select
                  aria-label="Select AI agent provider"
                  value={preferredProvider}
                  onChange={(e) => setPreferredProvider(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  <option value="auto">Auto Cascade (Free-First -&gt; Builtin)</option>
                  {(providers.length > 0
                    ? providers
                    : [
                        { providerId: 'gemini', displayName: 'Google Gemini (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'gemini-2.0-flash', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'nvidia', displayName: 'NVIDIA NIM (Free Prototyping)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'meta/llama-3.3-70b-instruct', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'groq', displayName: 'Groq LPU (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'llama-3.3-70b-versatile', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openrouter', displayName: 'OpenRouter (:free Gateway)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'deepseek/deepseek-chat-v3-0324:free', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'ollama', displayName: 'Ollama Local ($0 Offline)', costTier: 'LOCAL_FREE', freeTier: true, configured: false, model: 'qwen2.5-coder:7b', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'deepseek', displayName: 'DeepSeek Direct', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'deepseek-chat', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'qwen', displayName: 'Alibaba Qwen (DashScope)', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'qwen-plus', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'kimi', displayName: 'Moonshot Kimi (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'kimi-k2-0711-preview', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'perplexity', displayName: 'Perplexity Sonar (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'sonar', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'claude', displayName: 'Anthropic Claude (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'claude-3-5-sonnet-latest', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openai', displayName: 'OpenAI / Custom Gateway', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'gpt-4o-mini', envVars: [], freeQuotaNote: '', signupUrl: '' },
                      ]
                  ).map((prov) => (
                    <option key={prov.providerId} value={prov.providerId}>
                      {prov.displayName} [{prov.costTier}
                      {prov.configured ? ' · READY' : ''}]
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-2 text-[#CBD5E1]">
                <input
                  type="checkbox"
                  checked={freeOnly}
                  onChange={(e) => setFreeOnly(e.target.checked)}
                />
                <span>Enforce Free-Tier Only Guard ($0 Cost)</span>
              </label>

              <label className="block text-[#9FB0C0]">
                Optional Code Snippet to Evaluate Alongside Project Telemetry
                <textarea
                  aria-label="Threat analysis optional code snippet"
                  rows={3}
                  value={threatCode}
                  onChange={(e) => setThreatCode(e.target.value)}
                  placeholder="Optional: paste suspicious source snippet..."
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2 font-mono text-[11px] text-[#E6EDF3]"
                />
              </label>

              {threatResult && (
                <div className="space-y-4 border-t border-[#1F2833] pt-3">
                  <div className="grid gap-3 sm:grid-cols-4">
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <p className="text-[10px] uppercase text-[#6E7B88]">AI Risk Score</p>
                      <p className="mt-1 font-mono text-2xl font-bold text-[#A3E635]">
                        {threatResult.riskScore}/100
                      </p>
                    </div>
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <p className="text-[10px] uppercase text-[#6E7B88]">Threat Posture</p>
                      <div className="mt-2">
                        <StatusBadge
                          label={threatResult.riskLevel}
                          tone={
                            threatResult.riskLevel === 'CRITICAL'
                              ? 'red'
                              : threatResult.riskLevel === 'HIGH'
                                ? 'orange'
                                : 'amber'
                          }
                        />
                      </div>
                    </div>
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <p className="text-[10px] uppercase text-[#6E7B88]">Open Vulns / QA Bugs</p>
                      <p className="mt-1 font-mono text-lg font-semibold text-[#F8FAFC]">
                        {threatResult.openVulnerabilitiesCount} / {threatResult.openQaBugsCount}
                      </p>
                    </div>
                    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                      <p className="text-[10px] uppercase text-[#6E7B88]">Attack Chains</p>
                      <p className="mt-1 font-mono text-lg font-semibold text-amber-300">
                        {threatResult.attackChains.length}
                      </p>
                    </div>
                  </div>

                  <div className="rounded border border-[#1F2833] bg-[#10151B] p-3 text-[#CBD5E1]">
                    {threatResult.executiveSummary}
                  </div>

                  {threatResult.attackChains.map((chain) => (
                    <div
                      key={chain.chainId}
                      className="rounded border border-rose-500/40 bg-rose-950/20 p-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5 font-semibold text-rose-200">
                          <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
                          {chain.chainId}: {chain.title}
                        </span>
                        <StatusBadge label={chain.severity} tone="red" />
                      </div>
                      <p className="mt-1 text-[#E6EDF3]">{chain.summary}</p>
                      <p className="mt-1 font-mono text-[11px] text-[#A3E635]">
                        {chain.mitigationPriority}
                      </p>
                    </div>
                  ))}

                  <div className="space-y-2">
                    {threatResult.threats.map((item) => (
                      <div
                        key={item.threatId}
                        className="rounded border border-[#1F2833] bg-[#0A0D10] p-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#F8FAFC]">
                            {item.threatId} · {item.title}
                          </span>
                          <div className="flex flex-wrap items-center gap-1.5">
                            {item.inCisaKev && <StatusBadge label="CISA KEV" tone="red" />}
                            {item.aspmPriorityTier && (
                              <StatusBadge label={item.aspmPriorityTier} tone="amber" />
                            )}
                            {item.evidenceLevel && (
                              <StatusBadge label={item.evidenceLevel} tone="cyan" />
                            )}
                            <StatusBadge
                              label={`${item.severity} (${item.cvssScore})`}
                              tone={item.severity === 'CRITICAL' || item.severity === 'HIGH' ? 'red' : 'amber'}
                            />
                            {item.findingId && (
                              <button
                                type="button"
                                onClick={() => {
                                  handleSelectFixFinding(String(item.findingId));
                                  setActiveTab('fix');
                                }}
                                className="rounded border border-[#2B3746] bg-[#151B22] px-2 py-0.5 text-[11px] text-[#A3E635] hover:border-[#A3E635]"
                              >
                                Auto-Fix Code
                              </button>
                            )}
                          </div>
                        </div>
                        <p className="mt-1 font-mono text-[11px] text-cyan-300">
                          Where: {item.where} · {item.cweId} · {item.owaspCategory}
                        </p>
                        <p className="mt-1 text-[#CBD5E1]">Why: {item.why}</p>
                        <p className="mt-1 text-emerald-300">Fix: {item.recommendedFix}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </Panel>
        </div>
      )}

      {activeTab === 'fix' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title="AI Exact-Line Code Remediation"
            subtitle="Targets the exact line/rule where the vulnerability or QA defect occurred"
            className="lg:col-span-6"
            actions={<Wrench className="h-4 w-4 text-[#A3E635]" />}
          >
            <form onSubmit={(e) => void runFixCode(e)} className="space-y-3 text-xs">
              {vulnerabilities.length > 0 && (
                <label className="block text-[#9FB0C0]">
                  Load From Persisted Vulnerability (Optional)
                  <select
                    aria-label="Select finding for AI code fix"
                    value={fixVulnId}
                    onChange={(e) => handleSelectFixFinding(e.target.value)}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                  >
                    <option value="">Manual Code Snippet</option>
                    {vulnerabilities.map((v) => (
                      <option key={v.id} value={String(v.id)}>
                        [{v.severity}] #{v.id} · {v.title.slice(0, 52)}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              <div className="grid gap-2 sm:grid-cols-3">
                <label className="text-[#9FB0C0]">
                  Language
                  <select
                    aria-label="Code fix language"
                    value={fixLanguage}
                    onChange={(e) => setFixLanguage(e.target.value)}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1.5 text-xs text-[#E6EDF3]"
                  >
                    <option value="auto">Auto-detect</option>
                    <option value="python">Python</option>
                    <option value="javascript">JavaScript</option>
                    <option value="typescript">TypeScript</option>
                    <option value="java">Java</option>
                    <option value="yaml">YAML</option>
                    <option value="terraform">Terraform</option>
                    <option value="dockerfile">Dockerfile</option>
                    <option value="html">HTML</option>
                  </select>
                </label>
                <label className="text-[#9FB0C0]">
                  File Path
                  <input
                    aria-label="Code fix file path"
                    value={fixFilePath}
                    onChange={(e) => setFixFilePath(e.target.value)}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                </label>
                <label className="text-[#9FB0C0]">
                  Error Line #
                  <input
                    aria-label="Error line number"
                    type="number"
                    min={1}
                    value={fixLineNumber}
                    onChange={(e) => setFixLineNumber(Number(e.target.value))}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                </label>
              </div>

              <label className="block text-[#9FB0C0]">
                Source Code / Vulnerable Snippet
                <textarea
                  aria-label="Vulnerable source code for AI fix"
                  rows={10}
                  value={fixCodeText}
                  onChange={(e) => setFixCodeText(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#E6EDF3]"
                />
              </label>

              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3.5 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <Wrench className="h-3.5 w-3.5" />
                {busy ? 'Generating Fix...' : 'AI Fix at Error Line'}
              </button>
            </form>
          </Panel>

          <Panel
            title="Generated Code Patch & Unified Diff"
            subtitle={fixResult ? `${fixResult.safetyNotice}` : 'Run AI Fix to inspect exact line patch'}
            className="lg:col-span-6"
            actions={
              fixResult && (
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => void copyText(fixResult.fixedCode, 'fix')}
                    className="inline-flex items-center gap-1 rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                  >
                    {copiedFix ? <Check className="h-3 w-3 text-[#A3E635]" /> : <Copy className="h-3 w-3" />}
                    {copiedFix ? 'Copied' : 'Copy Fixed Code'}
                  </button>
                  <button
                    type="button"
                    onClick={onGoToRetest}
                    className="inline-flex items-center gap-1 rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10]"
                  >
                    <RefreshCw className="h-3 w-3" /> Retest
                  </button>
                </div>
              )
            }
          >
            {!fixResult ? (
              <EmptyState
                title="Ready to remediate error code"
                description="Select a vulnerability or paste vulnerable code and line number on the left, then click AI Fix at Error Line."
              />
            ) : (
              <div className="space-y-3 text-xs">
                <div className="rounded border border-emerald-500/30 bg-emerald-950/20 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-emerald-200">{fixResult.issueSummary}</span>
                    <StatusBadge
                      label={`Line ${fixResult.errorLineNumber} · ${fixResult.language}`}
                      tone="lime"
                    />
                  </div>
                  <p className="mt-1 text-[#CBD5E1]">{fixResult.explanation}</p>
                </div>

                {fixResult.changedLines.map((chg, idx) => (
                  <div
                    key={`${chg.lineNumber}-${idx}`}
                    className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5 font-mono text-[11px]"
                  >
                    <p className="text-[#A3E635]">
                      Line {chg.lineNumber}: {chg.reason}
                    </p>
                    <p className="mt-1 text-rose-300">- {chg.originalLine}</p>
                    <p className="text-emerald-300">+ {chg.fixedLine}</p>
                  </div>
                ))}

                <CodeViewer
                  title={`fixed://${fixResult.filePath ?? fixResult.language}`}
                  code={fixResult.fixedCode}
                />
                <CodeViewer title="unified-diff.patch" code={fixResult.unifiedDiff} />
              </div>
            )}
          </Panel>
        </div>
      )}

      {activeTab === 'optimize' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title="AI Performance & Complexity Optimizer"
            subtitle="Rewrites O(n^2) string loops, repeated regex compiles, range(len), and unbounded SQL queries"
            className="lg:col-span-6"
            actions={<Zap className="h-4 w-4 text-[#A3E635]" />}
          >
            <form onSubmit={(e) => void runOptimizeCode(e)} className="space-y-3 text-xs">
              <div className="grid gap-2 sm:grid-cols-2">
                <label className="text-[#9FB0C0]">
                  Language
                  <select
                    aria-label="Optimizer language"
                    value={optLanguage}
                    onChange={(e) => setOptLanguage(e.target.value)}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1.5 text-xs text-[#E6EDF3]"
                  >
                    <option value="auto">Auto-detect</option>
                    <option value="python">Python</option>
                    <option value="javascript">JavaScript</option>
                    <option value="typescript">TypeScript</option>
                    <option value="java">Java</option>
                    <option value="sql">SQL</option>
                  </select>
                </label>
                <label className="text-[#9FB0C0]">
                  File Label
                  <input
                    aria-label="Optimizer file label"
                    value={optFilePath}
                    onChange={(e) => setOptFilePath(e.target.value)}
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                </label>
              </div>

              <label className="block text-[#9FB0C0]">
                Code to Optimize
                <textarea
                  aria-label="Source code for AI optimization"
                  rows={11}
                  value={optCodeText}
                  onChange={(e) => setOptCodeText(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#E6EDF3]"
                />
              </label>

              <button
                type="submit"
                disabled={busy || !optCodeText.trim()}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3.5 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <Zap className="h-3.5 w-3.5" />
                {busy ? 'Optimizing...' : 'Optimize Code with AI'}
              </button>
            </form>
          </Panel>

          <Panel
            title="Optimized Output & Complexity Gain"
            subtitle={optResult ? optResult.safetyNotice : 'Run AI Optimizer to inspect complexity improvements'}
            className="lg:col-span-6"
            actions={
              optResult && (
                <button
                  type="button"
                  onClick={() => void copyText(optResult.optimizedCode, 'opt')}
                  className="inline-flex items-center gap-1 rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                >
                  {copiedOpt ? <Check className="h-3 w-3 text-[#A3E635]" /> : <Copy className="h-3 w-3" />}
                  {copiedOpt ? 'Copied' : 'Copy Optimized Code'}
                </button>
              )
            }
          >
            {!optResult ? (
              <EmptyState
                title="Ready to optimize your code"
                description="Paste Python, JS/TS, Java, or SQL code on the left and click Optimize Code with AI."
              />
            ) : (
              <div className="space-y-3 text-xs">
                <div className="grid gap-2 sm:grid-cols-2">
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Before Complexity</p>
                    <p className="mt-1 font-mono text-[11px] text-amber-300">
                      {optResult.estimatedComplexityBefore}
                    </p>
                  </div>
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">After Complexity</p>
                    <p className="mt-1 font-mono text-[11px] text-emerald-300">
                      {optResult.estimatedComplexityAfter}
                    </p>
                  </div>
                </div>
                <p className="rounded border border-[#1F2833] bg-[#10151B] p-2.5 text-[#CBD5E1]">
                  {optResult.speedupSummary}
                </p>

                {optResult.optimizations.map((opt, idx) => (
                  <div
                    key={`${opt.category}-${idx}`}
                    className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#F8FAFC]">
                        Line {opt.lineNumber} · {opt.title}
                      </span>
                      <StatusBadge label={opt.impact} tone="cyan" />
                    </div>
                    <p className="mt-1 font-mono text-[10px] text-[#A3E635]">
                      {opt.complexityBefore} -&gt; {opt.complexityAfter}
                    </p>
                    <p className="mt-1 text-[#8B98A5]">{opt.explanation}</p>
                  </div>
                ))}

                <CodeViewer
                  title={`optimized.${optResult.language}`}
                  code={optResult.optimizedCode}
                />
                {optResult.unifiedDiff && (
                  <CodeViewer title="optimization.diff" code={optResult.unifiedDiff} />
                )}
              </div>
            )}
          </Panel>
        </div>
      )}

      {activeTab === 'rca' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title="Multi-Signal Evidence-Grounded Root-Cause Analyzer"
            subtitle="Correlates failed QA executions, self-healing events, bugs, server logs & ASPM findings"
            className="lg:col-span-5"
            actions={<GitBranch className="h-4 w-4 text-[#A3E635]" />}
          >
            <div className="space-y-3 text-xs">
              <label className="block text-[#9FB0C0]">
                AI Agent Router (Free-Cost First)
                <select
                  aria-label="Select AI agent provider"
                  value={preferredProvider}
                  onChange={(e) => setPreferredProvider(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  <option value="auto">Auto Cascade (Free-First -&gt; Builtin)</option>
                  {(providers.length > 0
                    ? providers
                    : [
                        { providerId: 'gemini', displayName: 'Google Gemini (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'gemini-2.0-flash', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'nvidia', displayName: 'NVIDIA NIM (Free Prototyping)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'meta/llama-3.3-70b-instruct', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'groq', displayName: 'Groq LPU (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'llama-3.3-70b-versatile', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openrouter', displayName: 'OpenRouter (:free Gateway)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'deepseek/deepseek-chat-v3-0324:free', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'ollama', displayName: 'Ollama Local ($0 Offline)', costTier: 'LOCAL_FREE', freeTier: true, configured: false, model: 'qwen2.5-coder:7b', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'deepseek', displayName: 'DeepSeek Direct', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'deepseek-chat', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'qwen', displayName: 'Alibaba Qwen (DashScope)', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'qwen-plus', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'kimi', displayName: 'Moonshot Kimi (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'kimi-k2-0711-preview', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'perplexity', displayName: 'Perplexity Sonar (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'sonar', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'claude', displayName: 'Anthropic Claude (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'claude-3-5-sonnet-latest', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openai', displayName: 'OpenAI / Custom Gateway', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'gpt-4o-mini', envVars: [], freeQuotaNote: '', signupUrl: '' },
                      ]
                  ).map((prov) => (
                    <option key={prov.providerId} value={prov.providerId}>
                      {prov.displayName} [{prov.costTier}
                      {prov.configured ? ' · READY' : ''}]
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-2 text-[#CBD5E1]">
                <input
                  type="checkbox"
                  checked={freeOnly}
                  onChange={(e) => setFreeOnly(e.target.checked)}
                />
                <span>Enforce Free-Tier Only Guard ($0 Cost)</span>
              </label>

              <label className="block text-[#9FB0C0]">
                Optional Server / Stack / Browser Error Logs (One Line Per Entry)
                <textarea
                  aria-label="Diagnostic log lines for AI root-cause analysis"
                  rows={8}
                  value={rcaLogsText}
                  onChange={(e) => setRcaLogsText(e.target.value)}
                  placeholder="ERROR HTTP 500 java.lang.NullPointerException in OrderController&#10;WARN 401 unauthorized request on /api/admin/users"
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#E6EDF3]"
                />
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() => void runRootCauseAnalysis()}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3.5 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {busy ? 'Correlating Telemetry...' : 'Run Evidence-Grounded RCA'}
              </button>
            </div>
          </Panel>

          <Panel
            title="Root-Cause Hypothesis Tree & Cited Evidence"
            subtitle={rcaResult ? rcaResult.safetyNotice : 'Run RCA to separate APP_BUG, AUTH_MISCONFIG & LOCATOR_DRIFT'}
            className="lg:col-span-7"
          >
            {!rcaResult ? (
              <EmptyState
                title="No root-cause report executed yet"
                description="Click Run Evidence-Grounded RCA to correlate QA checks, traces, logs, and security alerts."
              />
            ) : (
              <div className="space-y-3 text-xs">
                <div className="grid gap-2 sm:grid-cols-4">
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Primary Cause</p>
                    <p className="mt-1 font-mono font-semibold text-[#A3E635]">
                      {rcaResult.primaryCategory}
                    </p>
                  </div>
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Faithfulness</p>
                    <p className="mt-1 font-mono font-semibold text-emerald-300">
                      {(rcaResult.faithfulnessScore * 100).toFixed(0)}%
                    </p>
                  </div>
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Observed / Confirmed</p>
                    <p className="mt-1 font-mono font-semibold text-[#F8FAFC]">
                      {rcaResult.observedFactsCount}
                    </p>
                  </div>
                  <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
                    <p className="text-[10px] uppercase text-[#6E7B88]">Inferred / Hypothesis</p>
                    <p className="mt-1 font-mono font-semibold text-amber-300">
                      {rcaResult.inferredCount + rcaResult.hypothesesCount}
                    </p>
                  </div>
                </div>
                <p className="rounded border border-[#1F2833] bg-[#10151B] p-3 text-[#CBD5E1]">
                  {rcaResult.executiveSummary}
                </p>
                {rcaResult.hypotheses.map((hyp) => (
                  <div key={hyp.hypothesisId} className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-[#F8FAFC]">
                        {hyp.hypothesisId} · {hyp.title}
                      </span>
                      <div className="flex gap-1">
                        <StatusBadge
                          label={hyp.evidenceLevel}
                          tone={
                            hyp.evidenceLevel === 'CONFIRMED' || hyp.evidenceLevel === 'OBSERVED'
                              ? 'green'
                              : hyp.evidenceLevel === 'INFERRED'
                                ? 'cyan'
                                : 'amber'
                          }
                        />
                        <StatusBadge label={hyp.category} tone="violet" />
                      </div>
                    </div>
                    <p className="mt-1 text-[#CBD5E1]">{hyp.rootCauseSummary}</p>
                    {hyp.evidenceRefs.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {hyp.evidenceRefs.map((ref, rIdx) => (
                          <span
                            key={`${ref.refId}-${rIdx}`}
                            className="rounded border border-[#2B3746] bg-[#151B22] px-2 py-0.5 font-mono text-[10px] text-cyan-300"
                          >
                            {ref.sourceType}:{ref.refId}
                          </span>
                        ))}
                      </div>
                    )}
                    <p className="mt-2 text-emerald-300">Action: {hyp.recommendedAction}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-[#8B98A5]">
                      Verify: {hyp.verificationStep}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}

      {activeTab === 'testgen' && (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title="AI QA Test Case Generator"
            subtitle="Synthesizes deduplicated, non-destructive Functional, UI, API & Regression specs for human review"
            className="lg:col-span-5"
            actions={<FlaskConical className="h-4 w-4 text-[#A3E635]" />}
          >
            <div className="space-y-3 text-xs">
              <label className="block text-[#9FB0C0]">
                AI Agent Router (Free-Cost First)
                <select
                  aria-label="Select AI agent provider"
                  value={preferredProvider}
                  onChange={(e) => setPreferredProvider(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                >
                  <option value="auto">Auto Cascade (Free-First -&gt; Builtin)</option>
                  {(providers.length > 0
                    ? providers
                    : [
                        { providerId: 'gemini', displayName: 'Google Gemini (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'gemini-2.0-flash', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'nvidia', displayName: 'NVIDIA NIM (Free Prototyping)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'meta/llama-3.3-70b-instruct', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'groq', displayName: 'Groq LPU (Free Tier)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'llama-3.3-70b-versatile', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openrouter', displayName: 'OpenRouter (:free Gateway)', costTier: 'FREE_TIER', freeTier: true, configured: false, model: 'deepseek/deepseek-chat-v3-0324:free', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'ollama', displayName: 'Ollama Local ($0 Offline)', costTier: 'LOCAL_FREE', freeTier: true, configured: false, model: 'qwen2.5-coder:7b', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'deepseek', displayName: 'DeepSeek Direct', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'deepseek-chat', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'qwen', displayName: 'Alibaba Qwen (DashScope)', costTier: 'PROMO_TRIAL', freeTier: true, configured: false, model: 'qwen-plus', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'kimi', displayName: 'Moonshot Kimi (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'kimi-k2-0711-preview', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'perplexity', displayName: 'Perplexity Sonar (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'sonar', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'claude', displayName: 'Anthropic Claude (BYOK)', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'claude-3-5-sonnet-latest', envVars: [], freeQuotaNote: '', signupUrl: '' },
                        { providerId: 'openai', displayName: 'OpenAI / Custom Gateway', costTier: 'BYOK_PAID', freeTier: false, configured: false, model: 'gpt-4o-mini', envVars: [], freeQuotaNote: '', signupUrl: '' },
                      ]
                  ).map((prov) => (
                    <option key={prov.providerId} value={prov.providerId}>
                      {prov.displayName} [{prov.costTier}
                      {prov.configured ? ' · READY' : ''}]
                    </option>
                  ))}
                </select>
              </label>

              <label className="flex items-center gap-2 text-[#CBD5E1]">
                <input
                  type="checkbox"
                  checked={freeOnly}
                  onChange={(e) => setFreeOnly(e.target.checked)}
                />
                <span>Enforce Free-Tier Only Guard ($0 Cost)</span>
              </label>

              <label className="block text-[#9FB0C0]">
                Optional Test Ideas / Focus Paths (One Per Line)
                <textarea
                  aria-label="Candidate test generation prompts"
                  rows={7}
                  value={genPromptInput}
                  onChange={(e) => setGenPromptInput(e.target.value)}
                  placeholder="Verify checkout form validates empty coupon gracefully&#10;Verify /api/admin/users rejects unsigned tokens"
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#E6EDF3]"
                />
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() => void runGenerateTests()}
                className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3.5 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                <FlaskConical className="h-3.5 w-3.5" />
                {busy ? 'Generating Specs...' : 'Generate Reviewable Test Specs'}
              </button>
              {genResult && (
                <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5 font-mono text-[11px] text-[#9FB0C0]">
                  Generated: <span className="text-[#A3E635]">{genResult.generatedCount}</span> ·
                  Duplicates Skipped: {genResult.skippedDuplicateCount} · Destructive Blocked:{' '}
                  <span className="text-amber-300">{genResult.skippedDestructiveCount}</span>
                </div>
              )}
            </div>
          </Panel>

          <Panel
            title="Human-Reviewed Test Queue & Promotion"
            subtitle={genResult ? genResult.safetyNotice : 'Approve generated tests to add them to your QA Test Library'}
            className="lg:col-span-7"
          >
            {(savedSpecs.length > 0 ? savedSpecs : (genResult?.testCases ?? [])).length === 0 ? (
              <EmptyState
                title="No AI-generated test specifications yet"
                description="Click Generate Reviewable Test Specs to synthesize regression, API, and UI checks from project findings."
              />
            ) : (
              <div className="space-y-3 text-xs">
                {(savedSpecs.length > 0 ? savedSpecs : (genResult?.testCases ?? [])).map((spec) => (
                  <div
                    key={`${spec.specKey}-${spec.dedupFingerprint}`}
                    className="rounded border border-[#1F2833] bg-[#0A0D10] p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#A3E635]">
                        {spec.specKey} · {spec.title}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <StatusBadge label={spec.suiteType} tone="violet" />
                        <StatusBadge label={spec.framework} tone="cyan" />
                        <StatusBadge
                          label={spec.reviewStatus}
                          tone={
                            spec.reviewStatus === 'APPROVED'
                              ? 'green'
                              : spec.reviewStatus === 'REJECTED'
                                ? 'red'
                                : 'amber'
                          }
                        />
                      </div>
                    </div>
                    <p className="mt-1 text-[#CBD5E1]">{spec.rationale}</p>
                    <CodeViewer title={`${spec.specKey.toLowerCase()}.spec`} code={spec.codePreview} />
                    {spec.id != null && spec.reviewStatus === 'PENDING_REVIEW' && (
                      <div className="mt-2 flex gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleReviewGeneratedSpec(spec.id as number, 'APPROVED')}
                          className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-semibold text-emerald-300"
                        >
                          <Check className="h-3 w-3" /> Approve &amp; Promote to Suite
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleReviewGeneratedSpec(spec.id as number, 'REJECTED')}
                          className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] text-rose-300"
                        >
                          <X className="h-3 w-3" /> Reject
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      )}
    </div>
  );
}
