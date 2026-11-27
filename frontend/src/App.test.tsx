import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';

describe('SentinelX Dashboard Shell', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('Control plane offline in unit test')),
    );
  });

  it('renders platform branding, authorized scope notice, auth panel, and module cards', async () => {
    render(<App />);
    expect(screen.getByRole('heading', { name: 'SENTINELX' })).toBeInTheDocument();
    expect(screen.getByText(/Strict Authorized Scope Enforcement Active/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Operator Sign In' })).toBeInTheDocument();
    expect(screen.getByText('Control Plane')).toBeInTheDocument();
    expect(screen.getByText('QA Automation Engine')).toBeInTheDocument();
    expect(await screen.findByText(/Control Plane: OFFLINE/i)).toBeInTheDocument();
  });

  it('signs in and renders project scope validator and admin RBAC panel', async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/system/status')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: {
                platform: 'SENTINELX',
                version: '0.1.0-SNAPSHOT',
                architecture: 'modular-monolith',
                currentPhase: 'PHASE_3_AUTH_AND_TARGET_SCOPE_SECURITY',
                strictAllowlistEnabled: true,
              },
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
      if (url.endsWith('/api/v1/projects')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: [
                {
                  id: 10,
                  projectKey: 'JUICE_SHOP',
                  name: 'OWASP Juice Shop',
                  description: null,
                  environment: 'LAB',
                  status: 'ACTIVE',
                  ownerUsername: 'secadmin',
                  createdAt: '2026-11-27T00:00:00Z',
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ success: true, data: [] }), { status: 200 }),
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    render(<App />);
    expect(await screen.findByText(/Control Plane: ONLINE/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'secadmin' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'S3ntinelX!Pass2026' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign In to Control Plane' }));

    expect(await screen.findByText(/Live Target Scope Validator/i)).toBeInTheDocument();
    expect(await screen.findByText(/Admin RBAC User Management/i)).toBeInTheDocument();
  });
});
