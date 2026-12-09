import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  FolderPlus,
  LayoutGrid,
  List,
  Plus,
  Radar,
  Server,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AssetSummary,
  type ProjectSummary,
  type RunnerAgentSummary,
  type SandboxPolicySummary,
  type ScopeValidationResponse,
  type TargetDiscoverySummary,
  type VerificationChallengeResponse,
} from '../../api/client';
import { ConfirmDialog, EmptyState, Panel, StatusBadge } from '../ui/Primitives';

interface TargetsViewProps {
  token: string;
  selectedOrgSlug: string;
  projects: ProjectSummary[];
  selectedProject: string;
  onSelectProject: (projectKey: string) => void;
  assets: AssetSummary[];
  canEditScope: boolean;
  isAdmin: boolean;
  globalSearch: string;
  onRefresh: (overrides?: { orgSlug?: string; projectKey?: string }) => Promise<void>;
  onStatus: (message: string) => void;
  onError: (message: string) => void;
}

export function TargetsView({
  token,
  selectedOrgSlug,
  projects,
  selectedProject,
  onSelectProject,
  assets,
  canEditScope,
  isAdmin,
  globalSearch,
  onRefresh,
  onStatus,
  onError,
}: TargetsViewProps) {
  const [viewMode, setViewMode] = useState<'list' | 'grid'>('list');
  const [filterAuth, setFilterAuth] = useState<'ALL' | 'AUTHORIZED' | 'PENDING'>('ALL');
  const [showWizard, setShowWizard] = useState(false);
  const [wizardStep, setWizardStep] = useState(1);

  const [projectKey, setProjectKey] = useState('');
  const [projectName, setProjectName] = useState('');
  const [projectEnv, setProjectEnv] = useState('STAGING');

  const [wizTargetType, setWizTargetType] = useState('WEB_APP');
  const [wizName, setWizName] = useState('');
  const [wizUrl, setWizUrl] = useState('http://localhost:3001');
  const [wizRepoUrl, setWizRepoUrl] = useState('');
  const [wizCriticality, setWizCriticality] = useState('HIGH');
  const [wizMethod, setWizMethod] = useState('LOCAL_LAB');
  const [wizAgentId, setWizAgentId] = useState('');

  const [authRefByAsset, setAuthRefByAsset] = useState<Record<number, string>>({});
  const [verifyMethodByAsset, setVerifyMethodByAsset] = useState<Record<number, string>>({});
  const [verifyTokenByAsset, setVerifyTokenByAsset] = useState<Record<number, string>>({});
  const [activeChallenge, setActiveChallenge] = useState<VerificationChallengeResponse | null>(null);
  const [revokeConfirmAsset, setRevokeConfirmAsset] = useState<AssetSummary | null>(null);

  const [probeUrl, setProbeUrl] = useState('http://localhost:3001/rest/user/login');
  const [probeResult, setProbeResult] = useState<ScopeValidationResponse | null>(null);
  const [discoveryResult, setDiscoveryResult] = useState<TargetDiscoverySummary | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = useState(false);

  const [agents, setAgents] = useState<RunnerAgentSummary[]>([]);
  const [newAgentName, setNewAgentName] = useState('');
  const [newAgentKey, setNewAgentKey] = useState('');
  const [createdAgentBanner, setCreatedAgentBanner] = useState<{ agentKey: string; token: string } | null>(null);
  const [sandboxPolicy, setSandboxPolicy] = useState<SandboxPolicySummary | null>(null);
  const [sandboxPolicyError, setSandboxPolicyError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    sentinelApi
      .getSandboxPolicy()
      .then((policy) => {
        if (active) {
          setSandboxPolicy(policy);
          setSandboxPolicyError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setSandboxPolicy(null);
          setSandboxPolicyError(
            err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Worker sandbox policy unavailable',
          );
        }
      });
    if (!selectedOrgSlug) {
      return () => {
        active = false;
      };
    }
    sentinelApi
      .listRunnerAgents(token, selectedOrgSlug)
      .then((list) => {
        if (active) setAgents(list);
      })
      .catch((err) => {
        if (active) {
          setAgents([]);
          if (err instanceof ApiClientError && err.status !== 403 && err.status !== 404) {
            onError(`[${err.errorCode}] ${err.message}`);
          }
        }
      });
    return () => {
      active = false;
    };
  }, [onError, selectedOrgSlug, token]);

  const filteredAssets = assets.filter((asset) => {
    if (filterAuth === 'AUTHORIZED' && !asset.authorized) return false;
    if (filterAuth === 'PENDING' && asset.authorized) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        asset.name.toLowerCase().includes(q) ||
        asset.baseUrlOrHost.toLowerCase().includes(q) ||
        (asset.repositoryUrl ?? '').toLowerCase().includes(q)
      );
    }
    return true;
  });

  async function handleCreateProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const payload = {
        projectKey: projectKey.trim().toUpperCase(),
        name: projectName.trim(),
        description: 'Managed from SentinelX Targets Workspace',
        environment: projectEnv,
      };
      const created = selectedOrgSlug
        ? await sentinelApi.createOrgProject(token, selectedOrgSlug, payload)
        : await sentinelApi.createProject(token, payload);
      setProjectKey('');
      setProjectName('');
      onSelectProject(created.projectKey);
      await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: created.projectKey });
      onStatus(`Created project ${created.projectKey}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'Project creation failed');
    }
  }

  async function handleWizardSave() {
    if (!selectedProject) return;
    const savedName = wizName.trim();
    const trimmedUrl = wizUrl.trim();
    const trimmedRepo = wizRepoUrl.trim();
    const effectiveRepo =
      trimmedRepo || (wizTargetType === 'REPOSITORY' ? trimmedUrl : '');
    const effectiveUrl = trimmedUrl || effectiveRepo;
    if (!savedName || !effectiveUrl) return;
    if (wizTargetType === 'REPOSITORY' && !effectiveRepo) {
      onError('GitHub / Git Repository URL is required for REPOSITORY targets.');
      return;
    }
    try {
      await sentinelApi.registerAsset(token, selectedProject, {
        name: savedName,
        assetType: wizTargetType,
        baseUrlOrHost: effectiveUrl,
        criticality: wizCriticality,
        repositoryUrl: effectiveRepo || undefined,
        verificationMethod: wizMethod,
        agentId: wizMethod === 'AGENT_TOKEN' && wizAgentId.trim() ? wizAgentId.trim() : undefined,
      });
      setWizName('');
      setWizRepoUrl('');
      setWizTargetType('WEB_APP');
      setWizUrl('http://localhost:3001');
      setWizMethod('LOCAL_LAB');
      setWizAgentId('');
      setWizardStep(1);
      setShowWizard(false);
      await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: selectedProject });
      onStatus(`Application ${savedName} onboarded as PENDING VERIFICATION / APPROVAL`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Onboarding failed');
    }
  }

  async function handleRequestChallenge(asset: AssetSummary) {
    if (!selectedProject) return;
    const fallbackMethod = asset.assetType === 'REPOSITORY' ? 'GITHUB_APP' : 'LOCAL_LAB';
    const defaultMethod =
      asset.verificationMethod !== 'ADMIN_APPROVAL' ? asset.verificationMethod : fallbackMethod;
    const method = verifyMethodByAsset[asset.id] ?? defaultMethod;
    try {
      const challenge = await sentinelApi.requestVerificationChallenge(
        token,
        selectedProject,
        asset.id,
        method,
      );
      setActiveChallenge(challenge);
      setVerifyTokenByAsset((prev) => ({ ...prev, [asset.id]: challenge.verificationToken }));
      onStatus(`Verification challenge issued for asset #${asset.id} (${method})`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Challenge failed');
    }
  }

  async function handleDiscoverPreview() {
    if (!selectedProject) return;
    const candidate = wizUrl.trim() || wizRepoUrl.trim();
    if (!candidate) return;
    setDiscoveryBusy(true);
    try {
      const summary = await sentinelApi.discoverTargetPreview(token, selectedProject, {
        targetUrl: candidate,
        hasRepositoryUrl: Boolean(wizRepoUrl.trim()),
      });
      setDiscoveryResult(summary);
      onStatus(
        summary.reachable
          ? `Discovered ${summary.detectedStack.length} stack marker(s) on ${summary.targetUrl}`
          : `Target probe complete (${summary.limitations[0] ?? 'unreachable'})`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Discovery probe failed');
    } finally {
      setDiscoveryBusy(false);
    }
  }

  async function handleDiscoverAsset(asset: AssetSummary) {
    if (!selectedProject) return;
    setDiscoveryBusy(true);
    try {
      const summary = await sentinelApi.discoverAssetStack(token, selectedProject, asset.id);
      setDiscoveryResult(summary);
      onStatus(
        summary.reachable
          ? `Auto-discovered ${summary.detectedStack.join(', ') || 'HTTP web surface'} for ${asset.name}`
          : `Auto-discovery could not reach ${asset.name}: ${summary.limitations[0] ?? 'offline'}`,
      );
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Asset discovery failed');
    } finally {
      setDiscoveryBusy(false);
    }
  }

  async function handleRegisterAgent(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrgSlug || !newAgentName.trim()) return;
    try {
      const created = await sentinelApi.registerRunnerAgent(token, selectedOrgSlug, {
        displayName: newAgentName.trim(),
        agentKey: newAgentKey.trim() || undefined,
        capabilities: ['DOCKER', 'PLAYWRIGHT', 'LOCALHOST'],
      });
      setCreatedAgentBanner({
        agentKey: created.agent.agentKey,
        token: created.plaintextToken,
      });
      setNewAgentName('');
      setNewAgentKey('');
      const refreshed = await sentinelApi.listRunnerAgents(token, selectedOrgSlug);
      setAgents(refreshed);
      onStatus(`Registered self-hosted runner agent ${created.agent.agentKey}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Agent registration failed');
    }
  }

  async function handleRevokeAgent(agentKey: string) {
    if (!selectedOrgSlug) return;
    try {
      await sentinelApi.revokeRunnerAgent(token, selectedOrgSlug, agentKey);
      const refreshed = await sentinelApi.listRunnerAgents(token, selectedOrgSlug);
      setAgents(refreshed);
      onStatus(`Revoked runner agent ${agentKey}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Agent revocation failed');
    }
  }

  async function handleRotateAgentToken(agentKey: string) {
    if (!selectedOrgSlug) return;
    try {
      const rotated = await sentinelApi.rotateRunnerAgentToken(token, selectedOrgSlug, agentKey);
      setCreatedAgentBanner({
        agentKey: rotated.agent.agentKey,
        token: rotated.plaintextToken,
      });
      const refreshed = await sentinelApi.listRunnerAgents(token, selectedOrgSlug);
      setAgents(refreshed);
      onStatus(`Rotated token for runner agent ${agentKey}; previous credential invalidated.`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Token rotation failed');
    }
  }

  async function handleVerifyOwnership(assetId: number) {
    if (!selectedProject) return;
    const submittedToken = (verifyTokenByAsset[assetId] ?? '').trim();
    try {
      await sentinelApi.verifyAssetOwnership(token, selectedProject, assetId, submittedToken);
      setActiveChallenge(null);
      await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: selectedProject });
      onStatus(`Verified & authorized asset #${assetId}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Verification failed');
    }
  }

  async function handleAuthorize(assetId: number) {
    if (!selectedProject) return;
    const ref = (authRefByAsset[assetId] ?? 'AUTH-LAB-2026-001').trim();
    try {
      await sentinelApi.authorizeAsset(token, selectedProject, assetId, ref);
      await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: selectedProject });
      onStatus(`Admin approved asset #${assetId} (${ref})`);
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'Authorization failed');
    }
  }

  async function handleRevokeConfirmed() {
    if (!selectedProject || !revokeConfirmAsset) return;
    const asset = revokeConfirmAsset;
    setRevokeConfirmAsset(null);
    try {
      await sentinelApi.revokeAsset(token, selectedProject, asset.id);
      await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: selectedProject });
      onStatus(`Revoked authorization for asset #${asset.id}`);
    } catch (err) {
      onError(err instanceof ApiClientError ? err.message : 'Revocation failed');
    }
  }

  async function handleValidateScope(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProject) return;
    setProbeResult(null);
    try {
      const result = await sentinelApi.validateScope(token, selectedProject, probeUrl);
      setProbeResult(result);
    } catch (err) {
      onError(err instanceof ApiClientError ? `[${err.errorCode}] ${err.message}` : 'Scope check failed');
    }
    await onRefresh({ orgSlug: selectedOrgSlug || undefined, projectKey: selectedProject });
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Targets &amp; Application Onboarding
          </h1>
          <p className="text-xs text-[#8B98A5]">
            Register authorized web apps, REST APIs, repositories, and AI endpoints inside isolated
            workspace projects.
          </p>
        </div>
        {canEditScope && selectedProject && (
          <button
            type="button"
            onClick={() => {
              setShowWizard((prev) => !prev);
              setWizardStep(1);
            }}
            className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
          >
            <Plus className="h-3.5 w-3.5" />
            {showWizard ? 'Close Target Wizard' : 'Add Target Wizard'}
          </button>
        )}
      </div>

      {showWizard && canEditScope && selectedProject && (
        <Panel
          title={`Guided Target Onboarding Wizard — Step ${wizardStep} of 6`}
          subtitle="All targets initialize unauthorized until ownership verification or admin approval."
        >
          <div className="mb-4 grid grid-cols-6 gap-1.5">
            {['1. Type', '2. Config', '3. Auth', '4. Request', '5. Connect', '6. Save'].map(
              (label, idx) => (
                <button
                  key={label}
                  type="button"
                  onClick={() => setWizardStep(idx + 1)}
                  className={`rounded border px-2 py-1 text-center font-mono text-[10px] ${
                    wizardStep === idx + 1
                      ? 'border-[#A3E635] bg-[#A3E635]/10 text-[#A3E635]'
                      : 'border-[#1F2833] bg-[#0A0D10] text-[#8B98A5]'
                  }`}
                >
                  {label}
                </button>
              ),
            )}
          </div>

          {wizardStep === 1 && (
            <div className="grid gap-2 sm:grid-cols-4">
              {[
                { val: 'WEB_APP', label: 'Web App / AI UI' },
                { val: 'REST_API', label: 'LLM / REST API' },
                { val: 'REPOSITORY', label: 'GitHub Repository' },
                { val: 'HOST', label: 'Localhost / Agent Host' },
              ].map((opt) => (
                <button
                  key={opt.val}
                  type="button"
                  onClick={() => {
                    setWizTargetType(opt.val);
                    if (opt.val === 'REPOSITORY') {
                      setWizMethod('GITHUB_APP');
                      if (wizUrl.trim() === 'http://localhost:3001') {
                        setWizUrl('');
                      }
                    } else {
                      if (!wizUrl.trim()) {
                        setWizUrl('http://localhost:3001');
                      }
                      if (wizMethod === 'GITHUB_APP') {
                        setWizMethod('LOCAL_LAB');
                      }
                    }
                  }}
                  className={`rounded border p-3 text-left text-xs ${
                    wizTargetType === opt.val
                      ? 'border-[#A3E635] bg-[#A3E635]/10 text-[#F8FAFC]'
                      : 'border-[#2B3746] bg-[#10151B] text-[#9FB0C0]'
                  }`}
                >
                  <p className="font-mono font-semibold">{opt.val}</p>
                  <p className="mt-1 text-[11px] text-[#8B98A5]">{opt.label}</p>
                </button>
              ))}
            </div>
          )}

          {wizardStep === 2 && (
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-[#9FB0C0]">
                Target Name
                <input
                  required
                  value={wizName}
                  onChange={(e) => setWizName(e.target.value)}
                  placeholder="SentinelX Staging App"
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                />
              </label>
              <label className="text-xs text-[#9FB0C0]">
                {wizTargetType === 'REPOSITORY'
                  ? 'Live Endpoint URL (Optional — defaults to Repo URL)'
                  : 'Endpoint URL or Host'}
                <input
                  required={wizTargetType !== 'REPOSITORY'}
                  value={wizUrl}
                  onChange={(e) => setWizUrl(e.target.value)}
                  placeholder={wizTargetType === 'REPOSITORY' ? 'http://localhost:3001 (optional)' : 'http://localhost:3001'}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
              </label>
              <label className="text-xs text-[#9FB0C0] sm:col-span-2">
                {wizTargetType === 'REPOSITORY'
                  ? 'GitHub / Git Repository URL *'
                  : 'GitHub Repository URL (Optional for White-box SAST/SCA)'}
                <input
                  required={wizTargetType === 'REPOSITORY'}
                  value={wizRepoUrl}
                  onChange={(e) => setWizRepoUrl(e.target.value)}
                  placeholder="https://github.com/org/repo"
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
              </label>
            </div>
          )}

          {wizardStep === 3 && (
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-[#9FB0C0]">
                Ownership Verification Method
                <select
                  value={wizMethod}
                  onChange={(e) => setWizMethod(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                >
                  <option value="LOCAL_LAB">LOCAL_LAB (localhost loopback challenge)</option>
                  <option value="HTTP_WELL_KNOWN">HTTP_WELL_KNOWN</option>
                  <option value="DNS_TXT">DNS_TXT</option>
                  <option value="GITHUB_APP">GITHUB_APP</option>
                  <option value="AGENT_TOKEN">AGENT_TOKEN</option>
                  <option value="ADMIN_APPROVAL">ADMIN_APPROVAL</option>
                </select>
                {wizMethod === 'AGENT_TOKEN' && (
                  <input
                    value={wizAgentId}
                    onChange={(e) => setWizAgentId(e.target.value)}
                    placeholder="Registered Runner Agent Key (e.g. runner-local01)"
                    aria-label="Bound Runner Agent Key"
                    className="mt-2 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                )}
              </label>
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 text-[11px] text-[#8B98A5]">
                Secrets/API credentials for tested targets are never stored or echoed in plaintext
                within frontend UI state.
              </div>
            </div>
          )}

          {wizardStep === 4 && (
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-[#9FB0C0]">
                Asset Criticality
                <select
                  value={wizCriticality}
                  onChange={(e) => setWizCriticality(e.target.value)}
                  className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                >
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </label>
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 text-[11px] text-[#8B98A5]">
                Project: <strong className="text-[#E6EDF3]">{selectedProject}</strong> · SSRF
                metadata blocks automatically enforced at registration.
              </div>
            </div>
          )}

          {wizardStep === 5 && (
            <div className="space-y-3 text-xs text-[#9FB0C0]">
              <p>
                Pre-registration Target Scope check confirms URI formatting &amp; metadata host
                safety before saving:
              </p>
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 font-mono text-[11px]">
                Target: <span className="text-[#A3E635]">{wizUrl.trim() || wizRepoUrl.trim() || '(none)'}</span> ({wizTargetType})
                {wizRepoUrl.trim() && <span className="block text-[#8B98A5]">Repo: {wizRepoUrl.trim()}</span>}
              </div>
              {selectedProject && (wizUrl.trim() || wizRepoUrl.trim()) && (
                <button
                  type="button"
                  disabled={discoveryBusy}
                  onClick={() => void handleDiscoverPreview()}
                  className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                >
                  <Radar className="h-3.5 w-3.5" />
                  {discoveryBusy ? 'Probing Stack...' : 'Probe Authorized Stack'}
                </button>
              )}
            </div>
          )}

          {wizardStep === 6 && (
            <div className="space-y-3 text-xs">
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 font-mono text-[11px] text-[#CBD5E1]">
                <p>Name: {wizName || '(enter name in Step 2)'}</p>
                <p>Type: {wizTargetType} · Criticality: {wizCriticality}</p>
                <p>Target: {wizUrl.trim() || wizRepoUrl.trim() || '(enter URL in Step 2)'}</p>
                {wizRepoUrl.trim() && <p>Repository: {wizRepoUrl.trim()}</p>}
                <p>Method: {wizMethod}</p>
              </div>
              <button
                type="button"
                disabled={
                  !wizName.trim() ||
                  (!wizUrl.trim() && !wizRepoUrl.trim()) ||
                  (wizTargetType === 'REPOSITORY' && !wizRepoUrl.trim() && !wizUrl.trim())
                }
                onClick={() => void handleWizardSave()}
                className="rounded bg-[#A3E635] px-4 py-2 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264] disabled:opacity-50"
              >
                Register Target Application
              </button>
            </div>
          )}

          <div className="mt-4 flex justify-between border-t border-[#1F2833] pt-3">
            <button
              type="button"
              disabled={wizardStep === 1}
              onClick={() => setWizardStep((s) => Math.max(1, s - 1))}
              className="rounded border border-[#2B3746] px-3 py-1 text-xs text-[#CBD5E1] disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={wizardStep === 6}
              onClick={() => setWizardStep((s) => Math.min(6, s + 1))}
              className="rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-3 py-1 text-xs font-medium text-[#A3E635] disabled:opacity-40"
            >
              Next Step
            </button>
          </div>
        </Panel>
      )}

      {activeChallenge && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-950/30 p-3.5 text-xs text-cyan-200">
          <p className="font-semibold">
            Ownership Verification Challenge ({activeChallenge.verificationMethod})
          </p>
          <p className="mt-1 font-mono text-[11px]">{activeChallenge.instructions}</p>
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Panel
          title="Workspace Projects"
          subtitle="Isolate targets, allowlists, and assessments per application"
        >
          <div className="space-y-3">
            <label className="block text-xs text-[#9FB0C0]">
              Active Project
              <select
                value={selectedProject}
                onChange={(e) => onSelectProject(e.target.value)}
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
              >
                {projects.length === 0 && <option value="">No projects registered yet</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.projectKey}>
                    {p.projectKey} — {p.name} ({p.environment})
                  </option>
                ))}
              </select>
            </label>

            {canEditScope && (
              <form onSubmit={(e) => void handleCreateProject(e)} className="space-y-2 border-t border-[#1F2833] pt-3">
                <p className="flex items-center gap-1.5 text-[11px] font-medium text-[#CBD5E1]">
                  <FolderPlus className="h-3.5 w-3.5 text-[#A3E635]" /> New Workspace Project
                </p>
                <div className="grid gap-2 sm:grid-cols-2">
                  <input
                    required
                    value={projectKey}
                    onChange={(e) => setProjectKey(e.target.value)}
                    placeholder="JUICE_SHOP"
                    className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  />
                  <select
                    aria-label="Project Environment"
                    value={projectEnv}
                    onChange={(e) => setProjectEnv(e.target.value)}
                    className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                  >
                    <option value="STAGING">STAGING</option>
                    <option value="LAB">LAB</option>
                    <option value="DEV">DEV</option>
                    <option value="SANDBOX">SANDBOX</option>
                  </select>
                </div>
                <input
                  required
                  value={projectName}
                  onChange={(e) => setProjectName(e.target.value)}
                  placeholder="OWASP Juice Shop"
                  className="w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                />
                <button
                  type="submit"
                  className="w-full rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                >
                  New Project
                </button>
              </form>
            )}
          </div>
        </Panel>

        <Panel
          title="Live Target Scope Validator"
          subtitle="Verify TargetScopeService authorization & block SSRF / out-of-scope URLs"
          className="lg:col-span-2"
        >
          {selectedProject ? (
            <div className="space-y-3">
              <form onSubmit={(e) => void handleValidateScope(e)} className="flex flex-wrap gap-2">
                <input
                  required
                  value={probeUrl}
                  onChange={(e) => setProbeUrl(e.target.value)}
                  placeholder="http://localhost:3001/rest/user/login"
                  className="min-w-60 flex-1 rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
                {canEditScope && (
                  <button
                    type="submit"
                    className="rounded bg-[#A3E635] px-4 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                  >
                    Validate Scope
                  </button>
                )}
              </form>

              {probeResult && (
                <div className="flex items-start gap-2 rounded border border-emerald-500/40 bg-emerald-950/30 p-3 text-xs text-emerald-200">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#A3E635]" />
                  <div>
                    <p className="font-mono font-semibold">
                      ALLOWED ({probeResult.authorizationRef})
                    </p>
                    <p className="mt-0.5 text-[11px]">{probeResult.reason}</p>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap gap-2 pt-1 text-[10px]">
                {[
                  'http://localhost:3001/rest/user/login',
                  'http://169.254.169.254/latest/meta-data',
                  'https://example.com',
                ].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setProbeUrl(preset)}
                    className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-0.5 font-mono text-[#8B98A5] hover:border-[#A3E635]/50 hover:text-[#E6EDF3]"
                  >
                    Test: {preset}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState
              title="Select or create a project"
              description="Target scope checks are isolated per workspace project."
            />
          )}
        </Panel>
      </div>

      <Panel
        title="Onboarded Applications & Ownership Verification"
        subtitle={selectedProject ? `Project ${selectedProject} · ${filteredAssets.length} matching targets` : 'No project selected'}
        actions={
          <div className="flex items-center gap-2">
            <select
              aria-label="Filter targets by authorization"
              value={filterAuth}
              onChange={(e) => setFilterAuth(e.target.value as 'ALL' | 'AUTHORIZED' | 'PENDING')}
              className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 text-[11px] text-[#E6EDF3]"
            >
              <option value="ALL">All Statuses</option>
              <option value="AUTHORIZED">Authorized Only</option>
              <option value="PENDING">Pending Only</option>
            </select>
            <div className="inline-flex rounded border border-[#2B3746] bg-[#0A0D10] p-0.5">
              <button
                type="button"
                aria-label="List view"
                onClick={() => setViewMode('list')}
                className={`rounded p-1 ${viewMode === 'list' ? 'bg-[#1B232D] text-[#A3E635]' : 'text-[#8B98A5]'}`}
              >
                <List className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                aria-label="Grid view"
                onClick={() => setViewMode('grid')}
                className={`rounded p-1 ${viewMode === 'grid' ? 'bg-[#1B232D] text-[#A3E635]' : 'text-[#8B98A5]'}`}
              >
                <LayoutGrid className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        }
      >
        {filteredAssets.length === 0 ? (
          <EmptyState
            title="No targets onboarded in this filter"
            description="Use the Guided Target Onboarding Wizard above to add your application URL or GitHub repository."
          />
        ) : (
          <div className={viewMode === 'grid' ? 'grid gap-3 md:grid-cols-2' : 'space-y-3'}>
            {filteredAssets.map((asset) => (
              <div
                key={asset.id}
                className="space-y-2.5 rounded-lg border border-[#1F2833] bg-[#10151B] p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-[#F8FAFC]">{asset.name}</span>
                      <StatusBadge label={asset.assetType} tone="cyan" />
                      <StatusBadge label={asset.criticality} tone={asset.criticality === 'CRITICAL' ? 'red' : 'neutral'} />
                      <StatusBadge
                        label={asset.authorized ? 'AUTHORIZED' : 'PENDING'}
                        tone={asset.authorized ? 'lime' : 'amber'}
                      />
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-[#9FB0C0]">
                      {asset.baseUrlOrHost}
                      {asset.repositoryUrl ? ` · ${asset.repositoryUrl}` : ''}
                    </p>
                    {asset.authorizationRef && (
                      <p className="mt-0.5 font-mono text-[10px] text-[#6E7B88]">
                        Ref: {asset.authorizationRef}
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {asset.authorized && canEditScope && (
                      <button
                        type="button"
                        disabled={discoveryBusy}
                        onClick={() => void handleDiscoverAsset(asset)}
                        className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1 font-medium text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-50"
                      >
                        <Radar className="h-3 w-3" />
                        Auto-Discover Stack
                      </button>
                    )}
                    {isAdmin && (
                      <>
                        {!asset.authorized ? (
                          <>
                            <input
                              value={authRefByAsset[asset.id] ?? 'AUTH-LAB-2026-001'}
                              onChange={(e) =>
                                setAuthRefByAsset((prev) => ({ ...prev, [asset.id]: e.target.value }))
                              }
                              aria-label={`Authorization ref for ${asset.name}`}
                              className="w-36 rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[11px] text-[#E6EDF3]"
                            />
                            <button
                              type="button"
                              onClick={() => void handleAuthorize(asset.id)}
                              className="rounded border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 font-medium text-emerald-300 hover:bg-emerald-500/20"
                            >
                              Approve
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setRevokeConfirmAsset(asset)}
                            className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 font-medium text-rose-300 hover:bg-rose-500/20"
                          >
                            Revoke
                          </button>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {!asset.authorized && canEditScope && (
                  <div className="flex flex-wrap items-center gap-2 border-t border-[#1F2833] pt-2.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-[#A3E635]" />
                    <select
                      aria-label={`Verification method for ${asset.name}`}
                      value={
                        verifyMethodByAsset[asset.id] ??
                        (asset.verificationMethod !== 'ADMIN_APPROVAL'
                          ? asset.verificationMethod
                          : asset.assetType === 'REPOSITORY'
                            ? 'GITHUB_APP'
                            : 'LOCAL_LAB')
                      }
                      onChange={(e) =>
                        setVerifyMethodByAsset((prev) => ({
                          ...prev,
                          [asset.id]: e.target.value,
                        }))
                      }
                      className="rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[11px] text-[#E6EDF3]"
                    >
                      <option value="LOCAL_LAB">LOCAL_LAB</option>
                      <option value="HTTP_WELL_KNOWN">HTTP_WELL_KNOWN</option>
                      <option value="DNS_TXT">DNS_TXT</option>
                      <option value="GITHUB_APP">GITHUB_APP</option>
                      <option value="AGENT_TOKEN">AGENT_TOKEN</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => void handleRequestChallenge(asset)}
                      className="inline-flex items-center gap-1 rounded border border-[#A3E635]/40 bg-[#A3E635]/10 px-2.5 py-1 text-[11px] font-medium text-[#A3E635] hover:bg-[#A3E635]/20"
                    >
                      <Sparkles className="h-3 w-3" />
                      Get Challenge
                    </button>
                    <input
                      value={verifyTokenByAsset[asset.id] ?? asset.verificationToken ?? ''}
                      onChange={(e) =>
                        setVerifyTokenByAsset((prev) => ({
                          ...prev,
                          [asset.id]: e.target.value,
                        }))
                      }
                      placeholder="sentinelx-verify-..."
                      aria-label={`Verification token for ${asset.name}`}
                      className="min-w-44 flex-1 rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[11px] text-[#E6EDF3]"
                    />
                    <button
                      type="button"
                      onClick={() => void handleVerifyOwnership(asset.id)}
                      className="rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                    >
                      Verify Ownership
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      {discoveryResult && (
        <Panel
          title={`Auto-Discovery Stack Profile — ${discoveryResult.targetUrl}`}
          subtitle={`Recommended Mode: ${discoveryResult.recommendedMode} · Forms: ${discoveryResult.formCount} · OpenAPI Endpoints: ${discoveryResult.apiEndpoints.length}`}
        >
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge
                label={discoveryResult.reachable ? `HTTP ${discoveryResult.httpStatus} REACHABLE` : 'UNREACHABLE'}
                tone={discoveryResult.reachable ? 'lime' : 'amber'}
              />
              {discoveryResult.authDetected && <StatusBadge label="AUTH GATE DETECTED" tone="cyan" />}
              {discoveryResult.detectedStack.map((tech) => (
                <StatusBadge key={tech} label={tech} tone="violet" />
              ))}
            </div>
            {discoveryResult.recommendedCategories.length > 0 && (
              <p className="font-mono text-[11px] text-[#CBD5E1]">
                Recommended Engines: {discoveryResult.recommendedCategories.join(', ')}
              </p>
            )}
            {discoveryResult.limitations.length > 0 && (
              <div className="rounded border border-amber-500/30 bg-amber-950/30 p-2.5 font-mono text-[11px] text-amber-200">
                {discoveryResult.limitations.join(' ')}
              </div>
            )}
          </div>
        </Panel>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Self-Hosted Runner Agents"
          subtitle={
            selectedOrgSlug
              ? `Register isolated local/Docker runners for org ${selectedOrgSlug}`
              : 'Select an organization workspace'
          }
        >
          <div className="space-y-3 text-xs">
            {canEditScope && selectedOrgSlug && (
              <form onSubmit={(e) => void handleRegisterAgent(e)} className="grid gap-2 sm:grid-cols-3">
                <input
                  required
                  value={newAgentName}
                  onChange={(e) => setNewAgentName(e.target.value)}
                  placeholder="Local Docker Runner"
                  aria-label="Runner Display Name"
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 text-xs text-[#E6EDF3]"
                />
                <input
                  value={newAgentKey}
                  onChange={(e) => setNewAgentKey(e.target.value)}
                  placeholder="runner-local-01 (optional)"
                  aria-label="Runner Agent Key"
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-xs text-[#E6EDF3]"
                />
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-1 rounded bg-[#A3E635] px-3 py-1.5 font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                >
                  <Server className="h-3.5 w-3.5" /> Register Runner Agent
                </button>
              </form>
            )}

            {createdAgentBanner && (
              <div
                data-testid="agent-token-banner"
                className="rounded border border-[#A3E635]/40 bg-[#A3E635]/10 p-3 font-mono text-[11px] text-[#D9F99D]"
              >
                <p className="font-semibold">
                  One-time Agent Token for {createdAgentBanner.agentKey}:
                </p>
                <p className="mt-1 break-all text-[#F8FAFC]">{createdAgentBanner.token}</p>
                <p className="mt-1 text-[10px] text-[#9FB0C0]">
                  Launch Agent: python -m sentinelx_security.agent_runner --server http://localhost:8080 --agent-key {createdAgentBanner.agentKey} --token {createdAgentBanner.token}
                </p>
              </div>
            )}

            {agents.length === 0 ? (
              <EmptyState
                title="No runner agents registered"
                description="Register a self-hosted runner to verify AGENT_TOKEN assets and isolate local target execution."
              />
            ) : (
              <div className="space-y-2">
                {agents.map((agent) => (
                  <div
                    key={agent.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1F2833] bg-[#0A0D10] p-2.5"
                  >
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-semibold text-[#E6EDF3]">{agent.agentKey}</span>
                        <StatusBadge
                          label={agent.status}
                          tone={agent.status === 'ONLINE' || agent.status === 'IDLE' ? 'green' : agent.status === 'REVOKED' || agent.status === 'OFFLINE' ? 'red' : 'amber'}
                        />
                        {agent.maxConcurrentJobs !== undefined && (
                          <StatusBadge
                            label={`JOBS ${agent.currentActiveJobs ?? 0}/${agent.maxConcurrentJobs}`}
                            tone="cyan"
                          />
                        )}
                      </div>
                      <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                        {agent.displayName} · {agent.capabilities.join(', ')}
                        {agent.allowedScopes?.length ? ` · Scopes: ${agent.allowedScopes.join(', ')}` : ''}
                        {agent.lastHeartbeatAt ? ` · Last heartbeat ${agent.lastHeartbeatAt}` : ''}
                      </p>
                    </div>
                    {canEditScope && agent.status !== 'REVOKED' && (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleRotateAgentToken(agent.agentKey)}
                          className="rounded border border-cyan-500/40 px-2 py-1 text-[11px] text-cyan-300 hover:bg-cyan-500/10"
                        >
                          Rotate Token
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleRevokeAgent(agent.agentKey)}
                          className="rounded border border-rose-500/40 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/10"
                        >
                          Revoke Agent
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>

        <Panel
          title="Hardened Container Isolation Policy"
          subtitle="Hardened non-root sandbox posture for QA & scanner execution"
        >
          <div className="space-y-2.5 text-xs text-[#9FB0C0]">
            <div className="flex flex-wrap gap-1.5">
              {!sandboxPolicy ? (
                <StatusBadge
                  label="SANDBOX POLICY UNAVAILABLE"
                  tone="amber"
                />
              ) : sandboxPolicy.effective_sandbox_ready ? (
                <StatusBadge label="DOCKER SANDBOX READY" tone="lime" />
              ) : sandboxPolicy.docker_daemon_available ? (
                <StatusBadge label="DOCKER UP · WORKER IMAGE NOT BUILT" tone="amber" />
              ) : (
                <StatusBadge label="DOCKER UNAVAILABLE · HOST PROCESS ONLY" tone="red" />
              )}
              {(sandboxPolicy?.enforcement ?? []).map((rule) => (
                <StatusBadge key={rule} label={rule} tone="green" />
              ))}
              {sandboxPolicy &&
                sandboxPolicy.enforcement.length === 0 &&
                (sandboxPolicy.configured_policy_controls ?? []).map((ctrl) => (
                  <StatusBadge key={ctrl} label={`${ctrl} (INACTIVE WITHOUT IMAGE)`} tone="neutral" />
                ))}
            </div>
            {sandboxPolicyError && (
              <p className="font-mono text-[11px] text-amber-300">{sandboxPolicyError}</p>
            )}
            {sandboxPolicy?.dockerfiles && sandboxPolicy.dockerfiles.length > 0 && (
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3 font-mono text-[11px] text-[#CBD5E1]">
                <p className="mb-1 flex items-center gap-1.5 text-[#A3E635]">
                  <Terminal className="h-3.5 w-3.5" /> Worker Sandbox Definitions ({sandboxPolicy.dockerfiles.join(', ')})
                </p>
                <code>
                  {sandboxPolicy.effective_sandbox_ready
                    ? 'Ephemeral Docker isolation active when executionTarget=EPHEMERAL_CONTAINER.'
                    : 'Build worker image from sandbox Dockerfiles before requesting EPHEMERAL_CONTAINER isolation.'}
                </code>
              </div>
            )}
          </div>
        </Panel>
      </div>

      <ConfirmDialog
        open={Boolean(revokeConfirmAsset)}
        title="Revoke Target Authorization"
        message={
          revokeConfirmAsset
            ? `Revoking ${revokeConfirmAsset.name} (${revokeConfirmAsset.baseUrlOrHost}) immediately evicts it from the Redis allowlist and blocks future assessments.`
            : ''
        }
        confirmLabel="Revoke Authorization"
        onConfirm={() => void handleRevokeConfirmed()}
        onCancel={() => setRevokeConfirmAsset(null)}
      />
    </div>
  );
}
