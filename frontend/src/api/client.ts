export type RoleType = 'ADMINISTRATOR' | 'SECURITY_ANALYST' | 'QA_ENGINEER' | 'VIEWER';
export type OrgRole = 'OWNER' | 'ADMIN' | 'DEVELOPER' | 'VIEWER';
export type AssessmentMode = 'BLACK_BOX' | 'WHITE_BOX' | 'FULL';

export interface AttackChainBrief {
  chainId: string;
  title: string;
  severity: string;
  summary: string;
  mitigationPriority: string;
  linkedItems: string[];
}

export interface ThreatBriefItem {
  threatId: string;
  findingId: number | null;
  title: string;
  severity: string;
  cvssScore: number;
  status: string;
  cweId: string;
  owaspCategory: string;
  what: string;
  where: string;
  why: string;
  impact: string;
  recommendedFix: string;
  verificationStep: string;
  confidence: number;
  evidenceLevel?: string | null;
  inCisaKev?: boolean | null;
  reachabilityStatus?: string | null;
  aspmPriorityTier?: string | null;
}

export interface AiThreatAnalyzeResponse {
  projectKey: string;
  targetUrl: string | null;
  engine: string;
  evaluated?: boolean;
  riskScore: number;
  riskLevel: string;
  openVulnerabilitiesCount: number;
  openQaBugsCount: number;
  severityBreakdown: Record<string, number>;
  executiveSummary: string;
  attackChains: AttackChainBrief[];
  threats: ThreatBriefItem[];
  safetyNotice: string;
}

export interface ChangedLineBrief {
  lineNumber: number;
  originalLine: string;
  fixedLine: string;
  reason: string;
}

export interface AiFixCodeResponse {
  engine: string;
  evaluated?: boolean;
  language: string;
  filePath: string | null;
  errorLineNumber: number;
  ruleId: string | null;
  cweId: string | null;
  issueSummary: string;
  explanation: string;
  originalCode: string;
  fixedCode: string;
  unifiedDiff: string;
  changedLines: ChangedLineBrief[];
  verificationSteps: string[];
  safetyNotice: string;
}

export interface OptimizationBrief {
  category: string;
  title: string;
  lineNumber: number;
  complexityBefore: string;
  complexityAfter: string;
  impact: string;
  explanation: string;
}

export interface AiOptimizeCodeResponse {
  engine: string;
  evaluated?: boolean;
  language: string;
  optimizationsCount: number;
  estimatedComplexityBefore: string;
  estimatedComplexityAfter: string;
  speedupSummary: string;
  originalCode: string;
  optimizedCode: string;
  unifiedDiff: string;
  optimizations: OptimizationBrief[];
  safetyNotice: string;
}

export interface EvidenceReferenceBrief {
  sourceType: string;
  refId: string;
  snippet: string;
  filePath?: string | null;
  endpointUrl?: string | null;
}

export interface RootCauseHypothesisBrief {
  hypothesisId: string;
  category: string;
  title: string;
  evidenceLevel: string;
  confidence: number;
  rootCauseSummary: string;
  causalChain: string[];
  evidenceRefs: EvidenceReferenceBrief[];
  recommendedAction: string;
  verificationStep: string;
}

export interface AiRootCauseResponse {
  reportId?: number | null;
  projectKey: string;
  engine: string;
  primaryCategory: string;
  faithfulnessScore: number | null;
  observedFactsCount: number;
  inferredCount: number;
  hypothesesCount: number;
  correlatedSignals: string[];
  hypotheses: RootCauseHypothesisBrief[];
  executiveSummary: string;
  safetyNotice: string;
}

export interface GeneratedTestSpecSummary {
  id?: number | null;
  specKey: string;
  suiteType: string;
  title: string;
  targetUrl?: string | null;
  priority: string;
  framework: string;
  rationale: string;
  evidenceLevel: string;
  citedRefs: string[];
  stepsOrAssertions: string[];
  codePreview: string;
  dedupFingerprint: string;
  requiresHumanReview?: boolean;
  reviewStatus: string;
}

export interface AiGenerateTestsResponse {
  projectKey: string;
  engine: string;
  generatedCount: number;
  skippedDuplicateCount: number;
  skippedDestructiveCount: number;
  testCases: GeneratedTestSpecSummary[];
  guardrailsApplied: string[];
  safetyNotice: string;
}

export interface AiProviderSummary {
  providerId: string;
  displayName: string;
  costTier: string;
  freeTier: boolean;
  configured: boolean;
  model: string;
  envVars: string[];
  freeQuotaNote: string;
  signupUrl: string;
}

export interface AiProvidersCatalogResponse {
  freeOnlyDefault: boolean;
  providers: AiProviderSummary[];
}

export interface AiChatResponse {
  projectKey: string;
  intent: string;
  mode: string;
  llmEvaluated?: boolean;
  providerStatus?: string;
  providerErrors?: Record<string, string>;
  reply: string;
  referencedIds: string[];
  codeFix: AiFixCodeResponse | null;
  optimization: AiOptimizeCodeResponse | null;
  threatOverview: AiThreatAnalyzeResponse | null;
  rootCauseReport?: AiRootCauseResponse | null;
  generatedTests?: AiGenerateTestsResponse | null;
  agentProvider?: string | null;
  agentModel?: string | null;
  agentCostTier?: string | null;
  attemptedProviders?: string[];
  suggestedPrompts: string[];
  safetyNotice: string;
}

export const TESTING_CATEGORIES = [
  'FUNCTIONAL_QA',
  'UI_TESTING',
  'REGRESSION_TESTING',
  'API_TESTING',
  'PERFORMANCE_TESTING',
  'SECURITY_TESTING',
  'DEPENDENCY_TESTING',
  'CONFIGURATION_TESTING',
  'ACCESSIBILITY_TESTING',
  'COMPATIBILITY_TESTING',
] as const;

export type TestingCategory = (typeof TESTING_CATEGORIES)[number];

export interface ApiEnvelope<T> {
  success: boolean;
  data?: T;
  errorCode?: string;
  message?: string;
  timestamp?: string;
  correlationId?: string;
}

export interface UserSummary {
  id: number;
  username: string;
  email: string;
  fullName: string;
  role: RoleType;
  enabled: boolean;
  failedLoginAttempts: number;
  lockedUntil: string | null;
  createdAt: string;
}

export interface AuthSession {
  tokenType: string;
  accessToken: string;
  accessTokenExpiresAt: string;
  refreshToken: string;
  refreshTokenExpiresAt: string;
  user: UserSummary;
}

export interface OrganizationSummary {
  id: number;
  slug: string;
  name: string;
  planTier: string;
  ownerUsername: string;
  callerRole: string;
  createdAt: string;
}

export interface OrgMemberSummary {
  id: number;
  username: string;
  email: string;
  fullName: string;
  orgRole: OrgRole;
  joinedAt: string;
}

export interface ApiKeySummary {
  id: number;
  organizationSlug: string;
  projectKey: string | null;
  name: string;
  keyPrefix: string;
  scopes: string[];
  lastUsedAt: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  createdByUsername: string | null;
  createdAt: string;
}

export interface ApiKeyCreatedResponse {
  key: ApiKeySummary;
  plaintextKey: string;
}

export interface ProjectSummary {
  id: number;
  projectKey: string;
  organizationSlug: string | null;
  name: string;
  description: string | null;
  environment: string;
  status: string;
  ownerUsername: string;
  createdAt: string;
}

export interface AssetSummary {
  id: number;
  projectKey: string;
  name: string;
  assetType: string;
  baseUrlOrHost: string;
  authorized: boolean;
  authorizationRef: string | null;
  authorizedByUsername: string | null;
  authorizedAt: string | null;
  criticality: string;
  repositoryUrl: string | null;
  verificationMethod: string;
  verificationToken: string | null;
  verifiedAt: string | null;
  agentId: string | null;
  createdAt: string;
}

export interface VerificationChallengeResponse {
  assetId: number;
  projectKey: string;
  verificationMethod: string;
  verificationToken: string;
  instructions: string;
}

export interface AssessmentSummary {
  id: number;
  assessmentKey: string;
  organizationSlug: string | null;
  projectKey: string;
  assetId: number;
  assetName: string;
  targetUrl: string;
  repositoryUrl: string | null;
  mode: AssessmentMode;
  categories: string[];
  status: string;
  triggerSource: string;
  parentAssessmentKey: string | null;
  triggeredByUsername: string | null;
  summary: Record<string, unknown>;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface ScopeValidationResponse {
  targetUrl: string;
  projectKey: string | null;
  authorized: boolean;
  host: string;
  matchedAssetId: number | null;
  authorizationRef: string | null;
  reason: string;
}

export interface AuditLogSummary {
  id: number;
  actorUsername: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: string;
  ipAddress: string | null;
  correlationId: string | null;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface SystemStatusSummary {
  platform: string;
  version: string;
  architecture: string;
  platformMode: string;
  strictAllowlistEnabled: boolean;
  javaVersion?: string;
}

export interface PlatformModuleDescriptor {
  id: string;
  name: string;
  domain: string;
  runtime?: string;
  stack?: string;
  status: string;
  supportTier: string;
}

export interface DatabaseHealthSummary {
  postgresql: string;
  redis: string;
  mongodb: string;
  neo4j: string;
}

export type BugStatus = 'OPEN' | 'IN_PROGRESS' | 'VERIFIED' | 'CLOSED';
export type VulnerabilityStatus =
  | 'OPEN'
  | 'TRIAGED'
  | 'IN_PROGRESS'
  | 'RESOLVED'
  | 'FALSE_POSITIVE'
  | 'ACCEPTED_RISK';

export interface ScanSummary {
  id: number;
  projectKey: string;
  assetId: number;
  assetName: string;
  assessmentKey: string | null;
  scanType: string;
  scannerName: string;
  profile: string;
  status: string;
  rawEvidenceDocId: string | null;
  triggeredByUsername: string | null;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface VulnerabilitySummary {
  id: number;
  projectKey: string;
  assetId: number;
  scanId: number | null;
  assessmentKey: string | null;
  fingerprint: string;
  scannerName: string | null;
  ruleId: string | null;
  title: string;
  description: string;
  cweId: string | null;
  owaspCategory: string | null;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  cvssScore: number;
  status: VulnerabilityStatus;
  filePath: string | null;
  lineNumber: number | null;
  packagePurl: string | null;
  fixedVersion: string | null;
  codeSnippet: string | null;
  endpointUrl?: string | null;
  httpMethod?: string | null;
  evidence?: string | null;
  remediation: string | null;
  humanVerified: boolean;
  detectedAt: string;
  updatedAt: string;
  reachabilityStatus?: string | null;
  epssScore?: number | null;
  inCisaKev?: boolean;
  aspmRiskScore?: number | null;
  aspmPriorityTier?: string | null;
}

export interface SecurityScanResultResponse {
  assessment: AssessmentSummary;
  scans: ScanSummary[];
  vulnerabilities: VulnerabilitySummary[];
  sastCount: number;
  scaCount: number;
  secretsCount: number;
  dastCount?: number;
  apiSecurityCount?: number;
  totalDependencies: number;
}

export interface ScannerRawEvidenceResponse {
  scanId: number;
  scannerName: string;
  schemaVersion: string;
  payloadSha256: string;
  collectedAt: string;
  rawPayload: Record<string, unknown>;
}

export interface TestExecutionSummary {
  id: number;
  caseKey: string;
  title: string;
  suiteType: string;
  priority: string;
  executionBatchId: string;
  status: string;
  durationMs: number;
  browserOrClient: string | null;
  failureReason: string | null;
  screenshotPath: string | null;
  screenshotUrl: string | null;
  executedAt: string;
  tracePath?: string | null;
  traceUrl?: string | null;
  failureCategory?: string | null;
  healedLocatorCount?: number;
  healingSummary?: string | null;
  domDigest?: string | null;
}

export interface TargetDiscoverySummary {
  projectKey: string;
  assetId: number | null;
  targetUrl: string;
  reachable: boolean;
  httpStatus: number;
  pageTitle: string | null;
  detectedStack: string[];
  discoveredRoutes: string[];
  apiEndpoints: string[];
  formCount: number;
  authDetected: boolean;
  authSignals: string[];
  recommendedMode: string;
  recommendedCategories: string[];
  limitations: string[];
}

export interface SandboxPolicySummary {
  default_whitebox: Record<string, unknown>;
  default_blackbox: Record<string, unknown>;
  default_qa?: Record<string, unknown>;
  docker_daemon_available?: boolean;
  qa_runner_image_present?: boolean;
  security_worker_image_present?: boolean;
  effective_sandbox_ready?: boolean;
  dockerfiles: string[];
  enforcement: string[];
  configured_policy_controls?: string[];
}

export interface RunnerAgentSummary {
  id: number;
  agentKey: string;
  displayName: string;
  tokenPrefix: string;
  hostname: string | null;
  capabilities: string[];
  status: string;
  lastHeartbeatAt: string | null;
  revokedAt: string | null;
  createdAt: string;
  allowedScopes?: string[];
  maxConcurrentJobs?: number;
  currentActiveJobs?: number;
  tokenExpiresAt?: string | null;
}

export interface RunnerAgentCreatedResponse {
  agent: RunnerAgentSummary;
  plaintextToken: string;
}

export interface JourneyStepPayload {
  action: string;
  selector?: string;
  value?: string;
  expectedText?: string;
}

export interface QaEvidenceArtifactSummary {
  id: number;
  artifactType: string;
  fileName: string;
  contentType: string;
  byteSize: number;
  sha256Digest: string | null;
  storageBackend: string;
  downloadUrl: string;
  createdAt: string;
}

export interface ExecutionJobSummary {
  id: number;
  jobKey: string;
  projectKey: string;
  assessmentKey: string;
  jobType: string;
  executionTarget: string;
  assignedAgentKey: string | null;
  status: string;
  priority: string;
  attemptCount: number;
  maxRetries: number;
  timeoutSeconds: number;
  failureReason: string | null;
  sandboxPolicy: Record<string, unknown>;
  resultSummary: Record<string, unknown>;
  queuedAt: string;
  leasedAt: string | null;
  startedAt: string | null;
  completedAt: string | null;
}

export interface BugReportSummary {
  id: number;
  bugKey: string;
  projectKey: string;
  testExecutionId: number | null;
  caseKey: string | null;
  title: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: BugStatus;
  reportedByUsername: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface QaAssessmentResultResponse {
  assessment: AssessmentSummary;
  passedCount: number;
  failedCount: number;
  skippedCount: number;
  totalDurationMs: number;
  p95LatencyMs: number;
  accessibilityScore: number | null;
  executions: TestExecutionSummary[];
  bugs: BugReportSummary[];
  artifacts?: QaEvidenceArtifactSummary[];
  jobKey?: string | null;
}

export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:8080';

export class ApiClientError extends Error {
  readonly status: number;
  readonly errorCode: string;

  constructor(status: number, errorCode: string, message: string) {
    super(message);
    this.status = status;
    this.errorCode = errorCode;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  token?: string,
): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set('Content-Type', 'application/json');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  let payload: ApiEnvelope<T>;
  try {
    payload = (await response.json()) as ApiEnvelope<T>;
  } catch {
    throw new ApiClientError(
      response.status,
      'INVALID_RESPONSE',
      `Control Plane returned non-JSON response (HTTP ${response.status})`,
    );
  }
  if (!response.ok || !payload.success || payload.data === undefined) {
    throw new ApiClientError(
      response.status,
      payload.errorCode ?? 'REQUEST_FAILED',
      payload.message ?? `HTTP ${response.status}`,
    );
  }
  return payload.data;
}

export const sentinelApi = {
  getSystemStatus: () => requestJson<SystemStatusSummary>('/api/v1/system/status'),

  getDatabaseHealth: () => requestJson<DatabaseHealthSummary>('/api/v1/system/databases/health'),

  getModules: () => requestJson<PlatformModuleDescriptor[]>('/api/v1/system/modules'),

  getTestingCategories: () => requestJson<string[]>('/api/v1/system/testing-categories'),

  login: (username: string, password: string) =>
    requestJson<AuthSession>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  register: (payload: { username: string; email: string; password: string; fullName: string }) =>
    requestJson<AuthSession>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  logout: (token: string, refreshToken: string) =>
    requestJson<{ loggedOut: boolean }>(
      '/api/v1/auth/logout',
      { method: 'POST', body: JSON.stringify({ refreshToken }) },
      token,
    ),

  listOrgs: (token: string) =>
    requestJson<OrganizationSummary[]>('/api/v1/orgs', {}, token),

  createOrg: (
    token: string,
    payload: { slug: string; name: string; planTier: 'DEVELOPER' | 'TEAM' | 'ENTERPRISE' },
  ) =>
    requestJson<OrganizationSummary>(
      '/api/v1/orgs',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listOrgMembers: (token: string, orgSlug: string) =>
    requestJson<OrgMemberSummary[]>(`/api/v1/orgs/${orgSlug}/members`, {}, token),

  upsertOrgMember: (
    token: string,
    orgSlug: string,
    payload: { username: string; orgRole: OrgRole },
  ) =>
    requestJson<OrgMemberSummary>(
      `/api/v1/orgs/${orgSlug}/members`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listOrgProjects: (token: string, orgSlug: string) =>
    requestJson<ProjectSummary[]>(`/api/v1/orgs/${orgSlug}/projects`, {}, token),

  createOrgProject: (
    token: string,
    orgSlug: string,
    payload: { projectKey: string; name: string; description: string; environment: string },
  ) =>
    requestJson<ProjectSummary>(
      `/api/v1/orgs/${orgSlug}/projects`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listProjects: (token: string) =>
    requestJson<ProjectSummary[]>('/api/v1/projects', {}, token),

  createProject: (
    token: string,
    payload: {
      projectKey: string;
      name: string;
      description: string;
      environment: string;
      organizationSlug?: string;
    },
  ) =>
    requestJson<ProjectSummary>(
      '/api/v1/projects',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listAssets: (token: string, projectKey: string) =>
    requestJson<AssetSummary[]>(`/api/v1/projects/${projectKey}/assets`, {}, token),

  registerAsset: (
    token: string,
    projectKey: string,
    payload: {
      name: string;
      assetType: string;
      baseUrlOrHost: string;
      criticality: string;
      repositoryUrl?: string;
      verificationMethod?: string;
      agentId?: string;
    },
  ) =>
    requestJson<AssetSummary>(
      `/api/v1/projects/${projectKey}/assets`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  requestVerificationChallenge: (
    token: string,
    projectKey: string,
    assetId: number,
    verificationMethod: string,
  ) =>
    requestJson<VerificationChallengeResponse>(
      `/api/v1/projects/${projectKey}/assets/${assetId}/verification-challenge`,
      { method: 'POST', body: JSON.stringify({ verificationMethod }) },
      token,
    ),

  verifyAssetOwnership: (
    token: string,
    projectKey: string,
    assetId: number,
    verificationToken: string,
  ) =>
    requestJson<AssetSummary>(
      `/api/v1/projects/${projectKey}/assets/${assetId}/verify`,
      { method: 'POST', body: JSON.stringify({ verificationToken }) },
      token,
    ),

  authorizeAsset: (
    token: string,
    projectKey: string,
    assetId: number,
    authorizationRef: string,
  ) =>
    requestJson<AssetSummary>(
      `/api/v1/projects/${projectKey}/assets/${assetId}/authorize`,
      { method: 'POST', body: JSON.stringify({ authorizationRef }) },
      token,
    ),

  revokeAsset: (token: string, projectKey: string, assetId: number) =>
    requestJson<AssetSummary>(
      `/api/v1/projects/${projectKey}/assets/${assetId}/revoke`,
      { method: 'POST' },
      token,
    ),

  validateScope: (token: string, projectKey: string, targetUrl: string) =>
    requestJson<ScopeValidationResponse>(
      `/api/v1/projects/${projectKey}/scope/validate`,
      { method: 'POST', body: JSON.stringify({ targetUrl, projectKey }) },
      token,
    ),

  listProjectAssessments: (token: string, projectKey: string) =>
    requestJson<AssessmentSummary[]>(`/api/v1/projects/${projectKey}/assessments`, {}, token),

  createAssessment: (
    token: string,
    projectKey: string,
    payload: {
      assetId: number;
      mode: AssessmentMode;
      fullAssessment: boolean;
      categories: string[];
    },
  ) =>
    requestJson<AssessmentSummary>(
      `/api/v1/projects/${projectKey}/assessments`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  retestAssessment: (token: string, assessmentKey: string) =>
    requestJson<AssessmentSummary>(
      `/api/v1/assessments/${assessmentKey}/retest`,
      { method: 'POST' },
      token,
    ),

  executeQa: (
    token: string,
    assessmentKey: string,
    payload: {
      p95BudgetMs?: number;
      captureScreenshot?: boolean;
      enableBrowserCapture?: boolean;
      captureTrace?: boolean;
      executeMultiStepJourney?: boolean;
      uiEngine?: 'PLAYWRIGHT' | 'SELENIUM' | 'BOTH';
      openApiSpecUrl?: string;
      runApiMutations?: boolean;
      journeySteps?: JourneyStepPayload[];
    } = {},
  ) =>
    requestJson<QaAssessmentResultResponse>(
      `/api/v1/assessments/${assessmentKey}/execute-qa`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  getQaResults: (token: string, assessmentKey: string) =>
    requestJson<QaAssessmentResultResponse>(
      `/api/v1/assessments/${assessmentKey}/qa-results`,
      {},
      token,
    ),

  listAssessmentArtifacts: (token: string, assessmentKey: string) =>
    requestJson<QaEvidenceArtifactSummary[]>(
      `/api/v1/assessments/${assessmentKey}/artifacts`,
      {},
      token,
    ),

  submitExecutionJob: (
    token: string,
    assessmentKey: string,
    payload: {
      jobType?: string;
      executionTarget?: 'CONTROL_PLANE_SANDBOX' | 'EPHEMERAL_CONTAINER' | 'SELF_HOSTED_AGENT';
      agentKey?: string;
      priority?: string;
      timeoutSeconds?: number;
      maxRetries?: number;
      uiEngine?: 'PLAYWRIGHT' | 'SELENIUM' | 'BOTH';
      captureScreenshot?: boolean;
      enableBrowserCapture?: boolean;
      captureTrace?: boolean;
      executeMultiStepJourney?: boolean;
      p95BudgetMs?: number;
      openApiSpecUrl?: string;
      runApiMutations?: boolean;
      journeySteps?: JourneyStepPayload[];
    } = {},
  ) =>
    requestJson<ExecutionJobSummary>(
      `/api/v1/assessments/${assessmentKey}/jobs`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listProjectJobs: (token: string, projectKey: string) =>
    requestJson<ExecutionJobSummary[]>(`/api/v1/projects/${projectKey}/jobs`, {}, token),

  cancelExecutionJob: (token: string, jobKey: string) =>
    requestJson<ExecutionJobSummary>(
      `/api/v1/jobs/${jobKey}/cancel`,
      { method: 'POST' },
      token,
    ),

  listProjectBugs: (token: string, projectKey: string) =>
    requestJson<BugReportSummary[]>(`/api/v1/projects/${projectKey}/bugs`, {}, token),

  updateBugStatus: (token: string, projectKey: string, bugId: number, status: BugStatus) =>
    requestJson<BugReportSummary>(
      `/api/v1/projects/${projectKey}/bugs/${bugId}/status`,
      { method: 'PATCH', body: JSON.stringify({ status }) },
      token,
    ),

  executeSecurity: (
    token: string,
    assessmentKey: string,
    payload: { profile?: 'SAFE' | 'STANDARD' | 'PASSIVE'; scanners?: string[] } = {},
  ) =>
    requestJson<SecurityScanResultResponse>(
      `/api/v1/assessments/${assessmentKey}/execute-security`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  executeDast: (
    token: string,
    assessmentKey: string,
    payload: {
      profile?: 'SAFE' | 'STANDARD' | 'PASSIVE';
      scanners?: string[];
      apiEndpoints?: string[];
    } = {},
  ) =>
    requestJson<SecurityScanResultResponse>(
      `/api/v1/assessments/${assessmentKey}/execute-dast`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  getSecurityResults: (token: string, assessmentKey: string) =>
    requestJson<SecurityScanResultResponse>(
      `/api/v1/assessments/${assessmentKey}/security-results`,
      {},
      token,
    ),

  listProjectScans: (token: string, projectKey: string) =>
    requestJson<ScanSummary[]>(`/api/v1/projects/${projectKey}/scans`, {}, token),

  listProjectVulnerabilities: (token: string, projectKey: string) =>
    requestJson<VulnerabilitySummary[]>(`/api/v1/projects/${projectKey}/vulnerabilities`, {}, token),

  updateVulnerabilityStatus: (
    token: string,
    projectKey: string,
    vulnerabilityId: number,
    status: VulnerabilityStatus,
    humanVerified?: boolean,
  ) =>
    requestJson<VulnerabilitySummary>(
      `/api/v1/projects/${projectKey}/vulnerabilities/${vulnerabilityId}/status`,
      { method: 'PATCH', body: JSON.stringify({ status, humanVerified }) },
      token,
    ),

  getScanRawEvidence: (token: string, scanId: number) =>
    requestJson<ScannerRawEvidenceResponse>(`/api/v1/scans/${scanId}/raw-evidence`, {}, token),

  analyzeAiThreats: (
    token: string,
    projectKey: string,
    payload: { vulnerabilityId?: number; codeSnippet?: string; targetUrl?: string } = {},
  ) =>
    requestJson<AiThreatAnalyzeResponse>(
      `/api/v1/projects/${projectKey}/ai/threats`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  fixCodeWithAi: (
    token: string,
    projectKey: string,
    payload: {
      vulnerabilityId?: number;
      bugId?: number;
      code?: string;
      language?: string;
      filePath?: string;
      lineNumber?: number;
    },
  ) =>
    requestJson<AiFixCodeResponse>(
      `/api/v1/projects/${projectKey}/ai/fix-code`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  optimizeCodeWithAi: (
    token: string,
    projectKey: string,
    payload: { code: string; language?: string; filePath?: string },
  ) =>
    requestJson<AiOptimizeCodeResponse>(
      `/api/v1/projects/${projectKey}/ai/optimize-code`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  chatWithAiCopilot: (
    token: string,
    projectKey: string,
    payload: {
      message: string;
      vulnerabilityId?: number;
      bugId?: number;
      codeSnippet?: string;
      language?: string;
      lineNumber?: number;
      history?: Array<{ role: string; content: string }>;
      preferredProvider?: string;
      freeOnly?: boolean;
    },
  ) =>
    requestJson<AiChatResponse>(
      `/api/v1/projects/${projectKey}/ai/chat`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listAiProviders: (token: string, projectKey: string) =>
    requestJson<AiProvidersCatalogResponse>(
      `/api/v1/projects/${projectKey}/ai/providers`,
      {},
      token,
    ),

  analyzeAiRootCause: (
    token: string,
    projectKey: string,
    payload: { targetUrl?: string; logs?: string[] } = {},
  ) =>
    requestJson<AiRootCauseResponse>(
      `/api/v1/projects/${projectKey}/ai/root-cause`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listAiRootCauseHistory: (token: string, projectKey: string) =>
    requestJson<AiRootCauseResponse[]>(
      `/api/v1/projects/${projectKey}/ai/root-cause/history`,
      {},
      token,
    ),

  generateAiTests: (
    token: string,
    projectKey: string,
    payload: { targetUrl?: string; maxCases?: number; candidatePrompts?: string[] } = {},
  ) =>
    requestJson<AiGenerateTestsResponse>(
      `/api/v1/projects/${projectKey}/ai/generate-tests`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  listAiGeneratedTests: (token: string, projectKey: string) =>
    requestJson<GeneratedTestSpecSummary[]>(
      `/api/v1/projects/${projectKey}/ai/generated-tests`,
      {},
      token,
    ),

  reviewAiGeneratedTest: (
    token: string,
    projectKey: string,
    specId: number,
    decision: 'APPROVED' | 'REJECTED',
  ) =>
    requestJson<GeneratedTestSpecSummary>(
      `/api/v1/projects/${projectKey}/ai/generated-tests/${specId}/review`,
      { method: 'PATCH', body: JSON.stringify({ decision }) },
      token,
    ),

  fetchAuthenticatedBlobUrl: async (token: string, relativePath: string): Promise<string> => {
    const response = await fetch(`${API_BASE}${relativePath}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      throw new ApiClientError(response.status, 'SCREENSHOT_ERROR', `HTTP ${response.status}`);
    }
    const blob = await response.blob();
    return URL.createObjectURL(blob);
  },

  listApiKeys: (token: string, orgSlug: string) =>
    requestJson<ApiKeySummary[]>(`/api/v1/orgs/${orgSlug}/api-keys`, {}, token),

  createApiKey: (
    token: string,
    orgSlug: string,
    payload: { name: string; projectKey?: string; scopes: string[]; expiresInDays?: number },
  ) =>
    requestJson<ApiKeyCreatedResponse>(
      `/api/v1/orgs/${orgSlug}/api-keys`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  revokeApiKey: (token: string, orgSlug: string, keyId: number) =>
    requestJson<ApiKeySummary>(
      `/api/v1/orgs/${orgSlug}/api-keys/${keyId}/revoke`,
      { method: 'POST' },
      token,
    ),

  listUsers: (token: string) =>
    requestJson<UserSummary[]>('/api/v1/admin/users', {}, token),

  createUser: (
    token: string,
    payload: {
      username: string;
      email: string;
      password: string;
      fullName: string;
      role: RoleType;
    },
  ) =>
    requestJson<UserSummary>(
      '/api/v1/admin/users',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  updateUserStatus: (token: string, userId: number, enabled: boolean, unlock: boolean) =>
    requestJson<UserSummary>(
      `/api/v1/admin/users/${userId}/status`,
      { method: 'PATCH', body: JSON.stringify({ enabled, unlock }) },
      token,
    ),

  listAuditLogs: (token: string) =>
    requestJson<AuditLogSummary[]>('/api/v1/audit-logs', {}, token),

  getSandboxPolicy: () =>
    requestJson<SandboxPolicySummary>('/api/v1/system/sandbox-policy'),

  discoverTargetPreview: (
    token: string,
    projectKey: string,
    payload: { targetUrl: string; hasRepositoryUrl?: boolean },
  ) =>
    requestJson<TargetDiscoverySummary>(
      `/api/v1/projects/${projectKey}/discover-preview`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  discoverAssetStack: (token: string, projectKey: string, assetId: number) =>
    requestJson<TargetDiscoverySummary>(
      `/api/v1/projects/${projectKey}/assets/${assetId}/discover`,
      { method: 'POST' },
      token,
    ),

  listRunnerAgents: (token: string, orgSlug: string) =>
    requestJson<RunnerAgentSummary[]>(`/api/v1/orgs/${orgSlug}/agents`, {}, token),

  registerRunnerAgent: (
    token: string,
    orgSlug: string,
    payload: {
      displayName: string;
      agentKey?: string;
      hostname?: string;
      capabilities?: string[];
      allowedScopes?: string[];
      maxConcurrentJobs?: number;
      tokenTtlDays?: number;
    },
  ) =>
    requestJson<RunnerAgentCreatedResponse>(
      `/api/v1/orgs/${orgSlug}/agents/register`,
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    ),

  rotateRunnerAgentToken: (token: string, orgSlug: string, agentKey: string) =>
    requestJson<RunnerAgentCreatedResponse>(
      `/api/v1/orgs/${orgSlug}/agents/${agentKey}/rotate-token`,
      { method: 'POST' },
      token,
    ),

  revokeRunnerAgent: (token: string, orgSlug: string, agentKey: string) =>
    requestJson<RunnerAgentSummary>(
      `/api/v1/orgs/${orgSlug}/agents/${agentKey}/revoke`,
      { method: 'POST' },
      token,
    ),

  downloadAuthenticatedArtifact: async (
    token: string,
    relativePath: string,
    fileName: string,
  ): Promise<void> => {
    const response = await fetch(`${API_BASE}${relativePath}`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      throw new ApiClientError(response.status, 'ARTIFACT_ERROR', `HTTP ${response.status}`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },
};
