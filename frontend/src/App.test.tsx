import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

describe('SentinelX Enterprise Security & QA Platform', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('Control plane offline in unit test')),
    );
  });

  it('renders obsidian enterprise branding, scope enforcement card, and auth workspace', async () => {
    render(<App />);
    expect(screen.getByRole('heading', { name: 'SENTINELX' })).toBeInTheDocument();
    expect(screen.getByText(/Strict Authorized Scope Enforcement Active/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Developer & Operator Sign In' })).toBeInTheDocument();
    expect(screen.getByText('Multi-Tenant Control Plane')).toBeInTheDocument();
    expect(screen.getByText('QA Automation Engine')).toBeInTheDocument();
    expect(await screen.findByText(/Control Plane: OFFLINE/i)).toBeInTheDocument();
  });

  function createEnterpriseFetchMock() {
    let currentAssets = [
      {
        id: 101,
        projectKey: 'JUICE_SHOP',
        name: 'SentinelX Demo Web',
        assetType: 'WEB_APP',
        baseUrlOrHost: 'http://localhost:3001',
        authorized: false,
        authorizationRef: null as string | null,
        authorizedByUsername: null as string | null,
        authorizedAt: null as string | null,
        criticality: 'HIGH',
        repositoryUrl: 'https://github.com/sentinelx/demo-target',
        verificationMethod: 'ADMIN_APPROVAL',
        verificationToken: null as string | null,
        verifiedAt: null as string | null,
        agentId: null,
        createdAt: '2026-11-28T00:00:00Z',
      },
    ];

    let currentAssessments: Array<{
      id: number;
      assessmentKey: string;
      organizationSlug: string;
      projectKey: string;
      assetId: number;
      assetName: string;
      targetUrl: string;
      repositoryUrl: string;
      mode: string;
      categories: string[];
      status: string;
      triggerSource: string;
      parentAssessmentKey: string | null;
      triggeredByUsername: string;
      summary: Record<string, unknown>;
      startedAt: string | null;
      completedAt: string | null;
      createdAt: string;
    }> = [];

    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/system/sandbox-policy')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                default_whitebox: { user: '10001:10001', network_mode: 'none' },
                default_blackbox: { user: '10001:10001', network_mode: 'sentinelx-lab-net' },
                dockerfiles: ['infrastructure/docker/security-worker.Dockerfile'],
                enforcement: ['NON_ROOT_UID_10001', 'CAP_DROP_ALL', 'WHITEBOX_NETWORK_NONE'],
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/system/status')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                platform: 'SENTINELX',
                version: '0.1.0-SNAPSHOT',
                architecture: 'modular-monolith',
                currentPhase: 'PHASE_4_QA_AUTOMATION_ENGINE',
                strictAllowlistEnabled: true,
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/system/databases/health')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: { postgresql: 'UP', redis: 'UP', mongodb: 'UP', neo4j: 'UP' },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/auth/login')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                tokenType: 'Bearer',
                accessToken: 'test.jwt.token',
                accessTokenExpiresAt: '2026-11-28T00:00:00Z',
                refreshToken: 'refresh-token',
                refreshTokenExpiresAt: '2026-12-05T00:00:00Z',
                user: {
                  id: 1,
                  username: 'secadmin',
                  email: 'secadmin@sentinelx.local',
                  fullName: 'Security Admin',
                  role: 'ADMINISTRATOR',
                  enabled: true,
                  failedLoginAttempts: 0,
                  lockedUntil: null,
                  createdAt: '2026-11-27T00:00:00Z',
                },
              },
            }),
            { status: 200 },
          ),
        );
      }

      const orgMatch = url.match(/\/api\/v1\/orgs\/([^/]+)\/projects$/);
      if (orgMatch && method === 'GET') {
        const slug = orgMatch[1];
        const list =
          slug === 'ws-secadmin'
            ? [
                {
                  id: 10,
                  projectKey: 'JUICE_SHOP',
                  organizationSlug: 'ws-secadmin',
                  name: 'OWASP Juice Shop',
                  description: null,
                  environment: 'LAB',
                  status: 'ACTIVE',
                  ownerUsername: 'secadmin',
                  createdAt: '2026-11-27T00:00:00Z',
                },
              ]
            : ((globalThis as { __extraProjects?: Record<string, unknown[]> }).__extraProjects?.[slug] ?? []);
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: list }), { status: 200 }),
        );
      }

      if (orgMatch && method === 'POST') {
        const slug = orgMatch[1];
        const parsed = init?.body ? (JSON.parse(String(init.body)) as Record<string, string>) : {};
        const createdProj = {
          id: 99,
          projectKey: parsed.projectKey ?? 'NEW_APP',
          organizationSlug: slug,
          name: parsed.name ?? 'New App',
          description: parsed.description ?? null,
          environment: parsed.environment ?? 'STAGING',
          status: 'ACTIVE',
          ownerUsername: 'secadmin',
          createdAt: '2026-12-05T00:00:00Z',
        };
        const bag = ((globalThis as { __extraProjects?: Record<string, unknown[]> }).__extraProjects ??= {});
        bag[slug] = [...(bag[slug] ?? []), createdProj];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: createdProj }), { status: 201 }),
        );
      }

      if (url.endsWith('/api/v1/orgs') && method === 'GET') {
        const extra = (globalThis as { __extraOrgs?: unknown[] }).__extraOrgs ?? [];
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: [
                {
                  id: 5,
                  slug: 'ws-secadmin',
                  name: 'Security Admin Workspace',
                  planTier: 'DEVELOPER',
                  ownerUsername: 'secadmin',
                  callerRole: 'OWNER',
                  createdAt: '2026-11-28T00:00:00Z',
                },
                ...extra,
              ],
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/orgs') && method === 'POST') {
        const parsed = init?.body ? (JSON.parse(String(init.body)) as Record<string, string>) : {};
        const createdOrg = {
          id: 55,
          slug: parsed.slug ?? 'ws-team2',
          name: parsed.name ?? 'Team Two',
          planTier: parsed.planTier ?? 'TEAM',
          ownerUsername: 'secadmin',
          callerRole: 'OWNER',
          createdAt: '2026-12-05T00:00:00Z',
        };
        (globalThis as { __extraOrgs?: unknown[] }).__extraOrgs = [
          ...((globalThis as { __extraOrgs?: unknown[] }).__extraOrgs ?? []),
          createdOrg,
        ];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: createdOrg }), { status: 201 }),
        );
      }

      if (url.endsWith('/api/v1/projects/JUICE_SHOP/assets') && method === 'GET') {
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: currentAssets }), { status: 200 }),
        );
      }

      if (url.endsWith('/verification-challenge')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                assetId: 101,
                projectKey: 'JUICE_SHOP',
                verificationMethod: 'LOCAL_LAB',
                verificationToken: 'sentinelx-verify-abc12345',
                instructions: 'Confirm loopback token sentinelx-verify-abc12345',
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/verify')) {
        currentAssets = [
          {
            ...currentAssets[0],
            authorized: true,
            authorizationRef: 'VERIFIED:LOCAL_LAB:sentinelx-verify-abc1',
            verifiedAt: '2026-11-28T00:01:00Z',
          },
        ];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: currentAssets[0] }), { status: 200 }),
        );
      }

      if (url.endsWith('/api/v1/projects/JUICE_SHOP/assessments') && method === 'GET') {
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: currentAssessments }), { status: 200 }),
        );
      }

      if (url.endsWith('/api/v1/projects/JUICE_SHOP/assessments') && method === 'POST') {
        const created = {
          id: 500,
          assessmentKey: 'ASM-DEMO001',
          organizationSlug: 'ws-secadmin',
          projectKey: 'JUICE_SHOP',
          assetId: 101,
          assetName: 'SentinelX Demo Web',
          targetUrl: 'http://localhost:3001',
          repositoryUrl: 'https://github.com/sentinelx/demo-target',
          mode: 'FULL',
          categories: [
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
          ],
          status: 'QUEUED',
          triggerSource: 'DASHBOARD',
          parentAssessmentKey: null,
          triggeredByUsername: 'secadmin',
          summary: { plannedEngines: ['QA_ENGINE_PLAYWRIGHT', 'SECURITY_ENGINE_DAST'] },
          startedAt: null,
          completedAt: null,
          createdAt: '2026-11-28T00:02:00Z',
        };
        currentAssessments = [created];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: created }), { status: 201 }),
        );
      }

      if (url.endsWith('/api/v1/assessments/ASM-DEMO001/retest') && method === 'POST') {
        const retest = {
          ...currentAssessments[0],
          id: 501,
          assessmentKey: 'ASM-RETEST2',
          triggerSource: 'RETEST',
          parentAssessmentKey: 'ASM-DEMO001',
        };
        currentAssessments = [retest, ...currentAssessments];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: retest }), { status: 201 }),
        );
      }

      if (url.includes('/qa-results') && method === 'GET') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                assessment: currentAssessments[0] ?? null,
                passedCount: 0,
                failedCount: 0,
                skippedCount: 0,
                totalDurationMs: 0,
                p95LatencyMs: 0,
                accessibilityScore: 100,
                executions: [],
                bugs: [],
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/execute-qa') && method === 'POST') {
        currentAssessments = currentAssessments.map((item) =>
          url.includes(item.assessmentKey)
            ? { ...item, status: 'COMPLETED', summary: { ...item.summary, qaPassed: 5, qaFailed: 1 } }
            : item,
        );
        const key = url.includes('ASM-RETEST2') ? 'ASM-RETEST2' : 'ASM-DEMO001';
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                assessment: currentAssessments.find((a) => a.assessmentKey === key) ?? currentAssessments[0],
                passedCount: 5,
                failedCount: 1,
                skippedCount: 0,
                totalDurationMs: 145,
                p95LatencyMs: 28,
                accessibilityScore: 70,
                executions: [
                  {
                    id: 901,
                    caseKey: 'QA-UI-01',
                    title: 'UI DOM structure verification',
                    suiteType: 'UI',
                    priority: 'P0',
                    executionBatchId: 'QA-BATCH-1',
                    status: 'PASSED',
                    durationMs: 42,
                    browserOrClient: 'HTTP_DOM_INSPECTOR',
                    failureReason: null,
                    screenshotPath: 'ASM-DEMO001-ui.png',
                    screenshotUrl: '/api/v1/assessments/ASM-DEMO001/screenshots/ASM-DEMO001-ui.png',
                    tracePath: 'ASM-DEMO001-trace.zip',
                    traceUrl: '/api/v1/assessments/ASM-DEMO001/traces/ASM-DEMO001-trace.zip',
                    executedAt: '2026-11-29T00:00:00Z',
                  },
                ],
                bugs: [
                  {
                    id: 801,
                    bugKey: 'BUG-PHASE401',
                    projectKey: 'JUICE_SHOP',
                    testExecutionId: 902,
                    caseKey: 'QA-A11Y-01',
                    title: 'Accessibility score 70/100 below 80 threshold',
                    description: 'Missing lang attribute on root html',
                    severity: 'MEDIUM',
                    status: 'OPEN',
                    reportedByUsername: 'secadmin',
                    createdAt: '2026-11-29T00:00:00Z',
                    updatedAt: '2026-11-29T00:00:00Z',
                  },
                ],
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/projects/JUICE_SHOP/bugs') && method === 'GET') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: [
                {
                  id: 801,
                  bugKey: 'BUG-PHASE401',
                  projectKey: 'JUICE_SHOP',
                  testExecutionId: 902,
                  caseKey: 'QA-A11Y-01',
                  title: 'Accessibility score 70/100 below 80 threshold',
                  description: 'Missing lang attribute on root html',
                  severity: 'MEDIUM',
                  status: 'OPEN',
                  reportedByUsername: 'secadmin',
                  createdAt: '2026-11-29T00:00:00Z',
                  updatedAt: '2026-11-29T00:00:00Z',
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/execute-dast') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                assessment: currentAssessments[0],
                scans: [
                  {
                    id: 702,
                    projectKey: 'JUICE_SHOP',
                    assetId: 101,
                    assetName: 'SentinelX Demo Web',
                    assessmentKey: 'ASM-DEMO001',
                    scanType: 'API_SECURITY',
                    scannerName: 'API_SECURITY',
                    profile: 'SAFE',
                    status: 'COMPLETED',
                    rawEvidenceDocId: 'mongo-doc-702',
                    triggeredByUsername: 'secadmin',
                    startedAt: '2026-11-29T00:00:00Z',
                    completedAt: '2026-11-29T00:00:01Z',
                    createdAt: '2026-11-29T00:00:00Z',
                  },
                ],
                vulnerabilities: [
                  {
                    id: 602,
                    projectKey: 'JUICE_SHOP',
                    assetId: 101,
                    scanId: 702,
                    assessmentKey: 'ASM-DEMO001',
                    fingerprint: 'api_security:demo-002',
                    scannerName: 'API_SECURITY',
                    ruleId: 'api.bola.unauthenticated-object-access',
                    title: 'BOLA / IDOR object exposure on /api/users/1',
                    description: 'Unauthenticated object access returned user PII',
                    cweId: 'CWE-639',
                    owaspCategory: 'API1:2023-Broken Object Level Authorization',
                    severity: 'HIGH',
                    cvssScore: 7.8,
                    status: 'OPEN',
                    filePath: null,
                    lineNumber: null,
                    packagePurl: null,
                    fixedVersion: null,
                    codeSnippet: null,
                    endpointUrl: 'http://localhost:3001/api/users/1',
                    httpMethod: 'GET',
                    evidence: '{"id":1,"email":"demo@sentinelx.local"}',
                    remediation: 'Enforce server-side object authorization',
                    humanVerified: false,
                    detectedAt: '2026-11-29T00:00:01Z',
                    updatedAt: '2026-11-29T00:00:01Z',
                  },
                ],
                sastCount: 0,
                scaCount: 0,
                secretsCount: 0,
                dastCount: 1,
                apiSecurityCount: 1,
                totalDependencies: 0,
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/execute-security') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                assessment: currentAssessments[0],
                scans: [
                  {
                    id: 701,
                    projectKey: 'JUICE_SHOP',
                    assetId: 101,
                    assetName: 'SentinelX Demo Web',
                    assessmentKey: 'ASM-DEMO001',
                    scanType: 'SAST',
                    scannerName: 'SEMGREP',
                    profile: 'SAFE',
                    status: 'COMPLETED',
                    rawEvidenceDocId: 'mongo-doc-701',
                    triggeredByUsername: 'secadmin',
                    startedAt: '2026-11-29T00:00:00Z',
                    completedAt: '2026-11-29T00:00:01Z',
                    createdAt: '2026-11-29T00:00:00Z',
                  },
                ],
                vulnerabilities: [
                  {
                    id: 601,
                    projectKey: 'JUICE_SHOP',
                    assetId: 101,
                    scanId: 701,
                    assessmentKey: 'ASM-DEMO001',
                    fingerprint: 'semgrep:demo-001',
                    scannerName: 'SEMGREP',
                    ruleId: 'python.lang.security.audit.eval-exec-detected',
                    title: 'Dangerous dynamic code execution via eval()',
                    description: 'Unsafe eval() sink detected',
                    cweId: 'CWE-95',
                    owaspCategory: 'A03:2021-Injection',
                    severity: 'HIGH',
                    cvssScore: 8.1,
                    status: 'OPEN',
                    filePath: 'src/app.py',
                    lineNumber: 5,
                    packagePurl: null,
                    fixedVersion: null,
                    codeSnippet: "eval('1+1')",
                    remediation: 'Use ast.literal_eval()',
                    humanVerified: false,
                    detectedAt: '2026-11-29T00:00:01Z',
                    updatedAt: '2026-11-29T00:00:01Z',
                  },
                ],
                sastCount: 1,
                scaCount: 0,
                secretsCount: 0,
                dastCount: 0,
                apiSecurityCount: 0,
                totalDependencies: 0,
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/projects/JUICE_SHOP/vulnerabilities') && method === 'GET') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: [
                {
                  id: 601,
                  projectKey: 'JUICE_SHOP',
                  assetId: 101,
                  scanId: 701,
                  assessmentKey: 'ASM-DEMO001',
                  fingerprint: 'semgrep:demo-001',
                  scannerName: 'SEMGREP',
                  ruleId: 'python.lang.security.audit.eval-exec-detected',
                  title: 'Dangerous dynamic code execution via eval()',
                  description: 'Unsafe eval() sink detected',
                  cweId: 'CWE-95',
                  owaspCategory: 'A03:2021-Injection',
                  severity: 'HIGH',
                  cvssScore: 8.1,
                  status: 'OPEN',
                  filePath: 'src/app.py',
                  lineNumber: 5,
                  packagePurl: null,
                  fixedVersion: null,
                  codeSnippet: "eval('1+1')",
                  remediation: 'Use ast.literal_eval()',
                  humanVerified: false,
                  detectedAt: '2026-11-29T00:00:01Z',
                  updatedAt: '2026-11-29T00:00:01Z',
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/api/v1/orgs/ws-secadmin/api-keys') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                key: {
                  id: 77,
                  organizationSlug: 'ws-secadmin',
                  projectKey: null,
                  name: 'GitHub Actions',
                  keyPrefix: 'sx_live_demo12',
                  scopes: ['READ', 'ASSESS_RUN'],
                  lastUsedAt: null,
                  expiresAt: null,
                  revokedAt: null,
                  createdByUsername: 'secadmin',
                  createdAt: '2026-11-28T00:03:00Z',
                },
                plaintextKey: 'sx_live_demo12_secret_value_for_ci',
              },
            }),
            { status: 201 },
          ),
        );
      }

      if (url.endsWith('/ai/threats') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                projectKey: 'JUICE_SHOP',
                targetUrl: 'http://localhost:3001',
                engine: 'BUILTIN_AI_THREAT_ENGINE',
                riskScore: 48,
                riskLevel: 'HIGH',
                openVulnerabilitiesCount: 1,
                openQaBugsCount: 1,
                severityBreakdown: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
                executiveSummary: 'Project JUICE_SHOP holds 1 High finding (AI Risk Score 48/100).',
                attackChains: [],
                threats: [
                  {
                    threatId: 'THR-01',
                    findingId: 801,
                    title: 'Dangerous dynamic code execution via eval()',
                    severity: 'HIGH',
                    cvssScore: 8.1,
                    status: 'OPEN',
                    cweId: 'CWE-95',
                    owaspCategory: 'A03:2021-Injection',
                    what: 'Unsafe eval() sink',
                    where: 'src/app.py:5',
                    why: 'Allows arbitrary code execution.',
                    impact: 'High RCE risk.',
                    recommendedFix: 'Use ast.literal_eval()',
                    verificationStep: 'Run Retest',
                    confidence: 0.95,
                  },
                ],
                safetyNotice: 'AI-GENERATED',
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/ai/fix-code') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                engine: 'BUILTIN_AI_CODE_FIXER',
                language: 'python',
                filePath: 'src/app.py',
                errorLineNumber: 5,
                ruleId: 'python.lang.security.audit.eval-exec-detected',
                cweId: 'CWE-95',
                issueSummary: 'Fixed eval() via ast.literal_eval()',
                explanation: 'Eliminated code injection at line 5.',
                originalCode: "eval('1+1')",
                fixedCode: "import ast\nast.literal_eval('1+1')",
                unifiedDiff: "--- a/src/app.py\n+++ b/src/app.py\n-eval('1+1')\n+ast.literal_eval('1+1')",
                changedLines: [
                  {
                    lineNumber: 5,
                    originalLine: "eval('1+1')",
                    fixedLine: "ast.literal_eval('1+1')",
                    reason: 'Safe literal parser',
                  },
                ],
                verificationSteps: ['Run Retest'],
                safetyNotice: 'AI-GENERATED',
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.endsWith('/ai/optimize-code') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                engine: 'BUILTIN_AI_CODE_OPTIMIZER',
                language: 'python',
                optimizationsCount: 1,
                estimatedComplexityBefore: 'O(n^2)',
                estimatedComplexityAfter: 'O(n)',
                speedupSummary: 'Replaced loop string concatenation cleanly.',
                originalCode: 'for r in rows: out += r',
                optimizedCode: 'out_parts.append(r)',
                unifiedDiff: '--- a/worker.py\n+++ b/worker.py',
                optimizations: [
                  {
                    category: 'STRING_BUILDER',
                    title: 'Avoid O(n^2) concatenation',
                    lineNumber: 3,
                    complexityBefore: 'O(n^2)',
                    complexityAfter: 'O(n)',
                    impact: 'HIGH',
                    explanation: 'Use list join',
                  },
                ],
                safetyNotice: 'AI-GENERATED',
              },
            }),
            { status: 200 },
          ),
        );
      }

      if (url.includes('/discover') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                projectKey: 'JUICE_SHOP',
                assetId: 101,
                targetUrl: 'http://localhost:3001',
                reachable: true,
                httpStatus: 200,
                pageTitle: 'OWASP Juice Shop',
                detectedStack: ['Express.js (Node.js)', 'Angular'],
                discoveredRoutes: ['http://localhost:3001/#/login'],
                apiEndpoints: ['http://localhost:3001/rest/user/login'],
                formCount: 1,
                authDetected: true,
                authSignals: ['HTML password login form detected'],
                recommendedMode: 'BLACK_BOX',
                recommendedCategories: ['FUNCTIONAL_QA', 'UI_TESTING', 'API_TESTING', 'SECURITY_TESTING'],
                limitations: [],
              },
            }),
            { status: 200 },
          ),
        );
      }

      const agentsListMatch = url.match(/\/api\/v1\/orgs\/([^/]+)\/agents$/);
      if (agentsListMatch && method === 'GET') {
        const list = (globalThis as { __runnerAgents?: unknown[] }).__runnerAgents ?? [];
        return Promise.resolve(
          new Response(JSON.stringify({ success: true, data: list }), { status: 200 }),
        );
      }

      const agentRegMatch = url.match(/\/api\/v1\/orgs\/([^/]+)\/agents\/register$/);
      if (agentRegMatch && method === 'POST') {
        const parsed = init?.body ? (JSON.parse(String(init.body)) as Record<string, string>) : {};
        const createdAgent = {
          id: 55,
          agentKey: parsed.agentKey || 'runner-local-01',
          displayName: parsed.displayName || 'Local Docker Runner',
          tokenPrefix: 'sx_agent_demo',
          hostname: null,
          capabilities: ['DOCKER', 'PLAYWRIGHT', 'LOCALHOST'],
          status: 'REGISTERED',
          lastHeartbeatAt: null,
          revokedAt: null,
          createdAt: '2026-12-06T00:00:00Z',
        };
        (globalThis as { __runnerAgents?: unknown[] }).__runnerAgents = [createdAgent];
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: { agent: createdAgent, plaintextToken: 'sx_agent_demo_token_phase7' },
            }),
            { status: 201 },
          ),
        );
      }

      if (url.endsWith('/ai/chat') && method === 'POST') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                projectKey: 'JUICE_SHOP',
                intent: 'THREAT_ANALYSIS',
                mode: 'BUILTIN_AI_ENGINE',
                reply: 'Prioritize eval() RCE fix on src/app.py:5.',
                referencedIds: ['VULN#801'],
                codeFix: null,
                optimization: null,
                threatOverview: null,
                suggestedPrompts: ['Fix line 5'],
                safetyNotice: 'AI-GENERATED',
              },
            }),
            { status: 200 },
          ),
        );
      }

      return Promise.resolve(
        new Response(JSON.stringify({ success: true, data: [] }), { status: 200 }),
      );
    });
    return fetchMock;
  }

  it('signs into SentinelX sidebar shell and verifies overview, targets, findings, and inline AI fix', async () => {
    vi.stubGlobal('fetch', createEnterpriseFetchMock());

    render(<App />);
    expect(await screen.findByText(/Control Plane: ONLINE/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'secadmin' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'S3ntinelX!Pass2026' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In to Control Plane' }));

    // 1. Overview Dashboard loads cleanly inside sidebar shell
    expect(await screen.findByRole('heading', { name: /Security & Quality Overview/i })).toBeInTheDocument();

    // 2. Navigate to Targets & verify self-service challenge flow
    fireEvent.click(screen.getByRole('button', { name: 'Targets' }));
    expect(await screen.findByText(/Live Target Scope Validator/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Get Challenge' }));
    expect(await screen.findByText(/Ownership Verification Challenge/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Verify Ownership' }));
    expect(await screen.findByText(/Verified & authorized asset #101/i)).toBeInTheDocument();

    // 3. Navigate to Assessments, launch FULL assessment, trigger Re-test
    fireEvent.click(screen.getByRole('button', { name: 'Assessments' }));
    expect(await screen.findByRole('heading', { name: /Assessment Center/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Launch Assessment' }));
    expect((await screen.findAllByText(/ASM-DEMO001/i)).length).toBeGreaterThan(0);
    fireEvent.click(await screen.findByRole('button', { name: 'Re-test' }));
    expect((await screen.findAllByText(/ASM-RETEST2/i)).length).toBeGreaterThan(0);

    // 4. Inspect persisted Phase 4 QA defect + AI Bug Fix + Phase 5 vulnerability + severity filter reset + sample findings
    fireEvent.click(screen.getByRole('button', { name: 'Findings' }));
    expect((await screen.findAllByText(/BUG-PHASE401/i)).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'AI Fix Error' }));
    expect(await screen.findByText(/Generated AI patch for QA defect BUG-PHASE401/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Security Vulnerabilities/i }));
    expect((await screen.findAllByText(/Dangerous dynamic code execution via eval\(\)/i)).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText('Filter vulnerabilities by severity'), {
      target: { value: 'CRITICAL' },
    });
    expect(await screen.findByText(/0 vulnerabilities matching filter \(CRITICAL\)/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Reset Severity Filter' }));
    expect((await screen.findAllByText(/Dangerous dynamic code execution via eval\(\)/i)).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'AI Fix Error' }));
    expect(await screen.findByText(/Fixed eval\(\) via ast\.literal_eval\(\)/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Preview Sample Findings UI/i }));
    expect((await screen.findAllByText(/AI-GENERATED · VERIFY BEFORE APPLY/i)).length).toBeGreaterThan(0);
  });

  it('verifies AI Security Copilot, Attack Playground, Test Library, and Settings', async () => {
    vi.stubGlobal('fetch', createEnterpriseFetchMock());

    render(<App />);
    expect(await screen.findByText(/Control Plane: ONLINE/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'secadmin' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'S3ntinelX!Pass2026' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In to Control Plane' }));
    expect(await screen.findByRole('heading', { name: /Security & Quality Overview/i })).toBeInTheDocument();

    // 4b. Verify dedicated AI Security Copilot (Chatbot, Threat Intel, Fix Code, Optimize Code)
    fireEvent.click(screen.getByRole('button', { name: /AI Security Copilot/i }));
    expect(await screen.findByRole('heading', { name: /SentinelX AI Copilot/i })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Analyze all security threats in this project' }));
    expect(await screen.findByText(/Prioritize eval\(\) RCE fix/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'AI Threat Intel' }));
    fireEvent.click(screen.getByRole('button', { name: 'Run AI Threat Analysis' }));
    expect(await screen.findByText('48/100')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Optimize Code' }));
    fireEvent.click(screen.getByRole('button', { name: 'Optimize Code with AI' }));
    expect(await screen.findByText(/Replaced loop string concatenation cleanly/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Attack Playground' }));
    expect(await screen.findByRole('heading', { name: /Attack & Scope Security Playground/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Test Library' }));
    expect(await screen.findByRole('heading', { name: /Security & QA Test Library/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Test Suites \(28\)/i })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Filter tests by phase readiness'), {
      target: { value: 'ACTIVE' },
    });
    expect(screen.queryByText(/SX-LLM-001/i)).not.toBeInTheDocument();
    expect(screen.getByText(/SX-DAST-023/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Filter tests by phase readiness'), {
      target: { value: 'UPCOMING' },
    });
    expect(screen.getByText(/SX-CONT-019/i)).toBeInTheDocument();
    expect(screen.getByText(/SX-CHAOS-028/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Security Risks \(22\)/i }));
    expect(await screen.findByText(/Application Security Risk Registry/i)).toBeInTheDocument();
    expect(screen.getAllByText(/RSK-WEB-01/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/RSK-INF-22/i).length).toBeGreaterThan(0);

    // 5. Navigate to Settings -> Scoped API keys + Admin RBAC
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    expect(await screen.findByText(/Admin RBAC User Management/i)).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText('GitHub Actions CI'), {
      target: { value: 'GitHub Actions' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Generate Key' }));
    expect(await screen.findByTestId('api-key-plaintext-banner')).toHaveTextContent(
      'sx_live_demo12_secret_value_for_ci',
    );
  });

  it('switches cleanly to a newly created workspace and project without stale state regressions', async () => {
    delete (globalThis as { __extraOrgs?: unknown[] }).__extraOrgs;
    delete (globalThis as { __extraProjects?: Record<string, unknown[]> }).__extraProjects;
    vi.stubGlobal('fetch', createEnterpriseFetchMock());

    render(<App />);
    expect(await screen.findByText(/Control Plane: ONLINE/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'secadmin' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'S3ntinelX!Pass2026' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In to Control Plane' }));
    expect(await screen.findByRole('heading', { name: /Security & Quality Overview/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'New' }));
    fireEvent.change(screen.getByPlaceholderText('team-slug'), { target: { value: 'ws-alpha' } });
    fireEvent.change(screen.getByPlaceholderText('Team Name'), { target: { value: 'Alpha Workspace' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Workspace' }));
    expect(await screen.findByText(/Created workspace organization Alpha Workspace/i)).toBeInTheDocument();
    expect(screen.getByLabelText('Active Workspace Organization')).toHaveValue('ws-alpha');

    fireEvent.click(screen.getByRole('button', { name: 'Targets' }));
    fireEvent.change(screen.getByPlaceholderText('JUICE_SHOP'), { target: { value: 'ALPHA_WEB' } });
    fireEvent.change(screen.getByPlaceholderText('OWASP Juice Shop'), { target: { value: 'Alpha Service' } });
    fireEvent.click(screen.getByRole('button', { name: 'New Project' }));
    expect(await screen.findByText(/Created project ALPHA_WEB/i)).toBeInTheDocument();
    expect(screen.getByLabelText('Navbar Active Project')).toHaveValue('ALPHA_WEB');
  });

  it('verifies Phase 7 target auto-discovery, runner agent registration, and trace actions', async () => {
    delete (globalThis as { __runnerAgents?: unknown[] }).__runnerAgents;
    vi.stubGlobal('fetch', createEnterpriseFetchMock());

    render(<App />);
    expect(await screen.findByText(/Control Plane: ONLINE/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'secadmin' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'S3ntinelX!Pass2026' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In to Control Plane' }));
    expect(await screen.findByText(/PHASE 7 ISOLATION & AGENTS ACTIVE/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Targets' }));
    expect(await screen.findByText(/Hardened Container Isolation Policy/i)).toBeInTheDocument();

    // Register a self-hosted runner agent
    fireEvent.change(screen.getByLabelText('Runner Display Name'), {
      target: { value: 'Local Docker Runner' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Register Runner Agent' }));
    expect(await screen.findByTestId('agent-token-banner')).toHaveTextContent(
      'sx_agent_demo_token_phase7',
    );
    expect(await screen.findByText('runner-local-01')).toBeInTheDocument();

    // Verify ownership then trigger Target Auto-Discovery
    fireEvent.click(await screen.findByRole('button', { name: 'Get Challenge' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Verify Ownership' }));
    expect(await screen.findByText(/Verified & authorized asset #101/i)).toBeInTheDocument();
    fireEvent.click(await screen.findByRole('button', { name: 'Auto-Discover Stack' }));
    expect((await screen.findAllByText(/Express\.js \(Node\.js\)/i)).length).toBeGreaterThan(0);
    expect(await screen.findByText(/AUTH GATE DETECTED/i)).toBeInTheDocument();

    // Launch assessment and run QA inside Monitor -> check Trace (.zip) button
    fireEvent.click(screen.getByRole('button', { name: 'Assessments' }));
    fireEvent.click(screen.getByRole('button', { name: 'Launch Assessment' }));
    expect((await screen.findAllByText(/ASM-DEMO001/i)).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: 'Live Monitor' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Run QA Engine' }));
    expect(await screen.findByRole('button', { name: /Trace \(\.zip\)/i })).toBeInTheDocument();
  });
});
