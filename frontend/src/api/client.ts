export type RoleType = 'ADMINISTRATOR' | 'SECURITY_ANALYST' | 'QA_ENGINEER' | 'VIEWER';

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

export interface ProjectSummary {
  id: number;
  projectKey: string;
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

  const payload = (await response.json()) as ApiEnvelope<T>;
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

  listProjects: (token: string) =>
    requestJson<ProjectSummary[]>('/api/v1/projects', {}, token),

  createProject: (
    token: string,
    payload: { projectKey: string; name: string; description: string; environment: string },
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
    payload: { name: string; assetType: string; baseUrlOrHost: string; criticality: string },
  ) =>
    requestJson<AssetSummary>(
      `/api/v1/projects/${projectKey}/assets`,
      { method: 'POST', body: JSON.stringify(payload) },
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
};
