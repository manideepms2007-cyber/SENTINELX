import { useState, type FormEvent } from 'react';
import { ArrowRight, KeyRound, Lock, ShieldCheck, Terminal, UserPlus } from 'lucide-react';
import {
  ApiClientError,
  sentinelApi,
  type AuthSession,
  type DatabaseHealthSummary,
  type SystemStatusSummary,
} from '../api/client';
import { StatusBadge } from './ui/Primitives';

interface AuthPanelProps {
  onAuthenticated: (session: AuthSession) => void;
  backendStatus: 'checking' | 'online' | 'offline';
  statusMeta: SystemStatusSummary | null;
  dbHealth: DatabaseHealthSummary | null;
}

export function AuthPanel({
  onAuthenticated,
  backendStatus,
  statusMeta,
  dbHealth,
}: AuthPanelProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const session =
        mode === 'login'
          ? await sentinelApi.login(username, password)
          : await sentinelApi.register({ username, email, password, fullName });
      onAuthenticated(session);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(`[${err.errorCode}] ${err.message}`);
      } else {
        setError('Unable to reach Control Plane authentication endpoint');
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="sx-grid-backdrop min-h-screen bg-[#0A0D10] text-[#E6EDF3]">
      <header className="border-b border-[#1F2833] bg-[#10151B]/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded border border-[#A3E635]/40 bg-[#A3E635]/10">
              <ShieldCheck className="h-4 w-4 text-[#A3E635]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-[#E6EDF3]">SENTINELX</h1>
                <StatusBadge label="DEV SECURITY SAAS" tone="lime" />
              </div>
              <p className="text-[11px] text-[#8B98A5]">
                Enterprise QA Automation, AppSec &amp; AI Testing Control Plane
              </p>
            </div>
          </div>

          <div data-testid="backend-status-badge" className="flex items-center gap-2">
            <StatusBadge
              label={`Control Plane: ${backendStatus.toUpperCase()}`}
              tone={
                backendStatus === 'online'
                  ? 'lime'
                  : backendStatus === 'checking'
                    ? 'amber'
                    : 'red'
              }
            />
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl gap-8 px-6 py-10 lg:grid-cols-12 lg:items-start">
        <div className="space-y-6 lg:col-span-7">
          <div className="space-y-3">
            <div className="inline-flex items-center gap-2 rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#9FB0C0]">
              <Terminal className="h-3.5 w-3.5 text-[#A3E635]" />
              <span>Multi-Tenant Developer Platform · Strict Target Scope Guardrails</span>
            </div>
            <h2 className="text-3xl font-bold tracking-tight text-[#F8FAFC] sm:text-4xl">
              Test applications, APIs, and AI agents with{' '}
              <span className="text-[#A3E635]">verified control</span>.
            </h2>
            <p className="max-w-2xl text-sm leading-relaxed text-[#8B98A5]">
              Register your developer workspace, verify target ownership, mint scoped CI/CD API
              keys, and orchestrate Black-box, White-box, and Retest assessments across all 10 QA
              and cybersecurity categories.
            </p>
          </div>

          <div className="rounded-lg border border-[#1F2833] bg-[#151B22] p-4">
            <div className="flex items-start gap-3">
              <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#A3E635]" />
              <div>
                <p className="text-xs font-semibold text-[#E6EDF3]">
                  Strict Authorized Scope Enforcement Active
                </p>
                <p className="mt-1 text-xs text-[#8B98A5]">
                  Every probe and assessment requires verified ownership or admin allowlist approval.
                  Metadata IPs, external unverified domains, and credential URLs fail closed.
                </p>
              </div>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-lg border border-[#1F2833] bg-[#10151B] p-3.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-[#A3E635]">
                Control Plane
              </p>
              <p className="mt-1 text-xs font-semibold text-[#E6EDF3]">Multi-Tenant Control Plane</p>
              <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                Java 21 · Spring Boot 3.5 · HS256 JWT + X-API-Key
              </p>
            </div>
            <div className="rounded-lg border border-[#1F2833] bg-[#10151B] p-3.5">
              <p className="font-mono text-[10px] uppercase tracking-wider text-cyan-400">
                Execution Plane
              </p>
              <p className="mt-1 text-xs font-semibold text-[#E6EDF3]">QA Automation Engine</p>
              <p className="mt-0.5 text-[11px] text-[#8B98A5]">
                Playwright · Selenium · REST Assured · SAST / DAST Scanners
              </p>
            </div>
          </div>

          <div className="rounded-lg border border-[#1F2833] bg-[#10151B] p-3.5 font-mono text-[11px] text-[#8B98A5]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                Mode: <strong className="text-[#E6EDF3]">{statusMeta?.platformMode ?? 'OFFLINE'}</strong>
              </span>
              <span>
                Strict Allowlist:{' '}
                <strong className={statusMeta ? 'text-[#A3E635]' : 'text-amber-300'}>
                  {statusMeta
                    ? statusMeta.strictAllowlistEnabled
                      ? 'ENFORCED'
                      : 'DISABLED'
                    : 'UNKNOWN (OFFLINE)'}
                </strong>
              </span>
            </div>
            {dbHealth && (
              <div className="mt-2 flex flex-wrap gap-3 border-t border-[#1F2833] pt-2 text-[10px]">
                <span>PG: <strong className="text-emerald-300">{dbHealth.postgresql}</strong></span>
                <span>Redis: <strong className="text-emerald-300">{dbHealth.redis}</strong></span>
                <span>Mongo: <strong className="text-emerald-300">{dbHealth.mongodb}</strong></span>
                <span>Neo4j: <strong className="text-emerald-300">{dbHealth.neo4j}</strong></span>
              </div>
            )}
          </div>
        </div>

        <section
          aria-label="Operator Authentication"
          className="rounded-lg border border-[#2B3746] bg-[#151B22] p-6 shadow-2xl lg:col-span-5"
        >
          <div className="mb-5 flex items-center justify-between border-b border-[#1F2833] pb-4">
            <div className="flex items-center gap-2.5">
              {mode === 'login' ? (
                <KeyRound className="h-4 w-4 text-[#A3E635]" />
              ) : (
                <UserPlus className="h-4 w-4 text-[#A3E635]" />
              )}
              <div>
                <h2 className="text-sm font-semibold text-[#E6EDF3]">
                  {mode === 'login' ? 'Developer & Operator Sign In' : 'Developer Workspace Sign Up'}
                </h2>
                <p className="text-[11px] text-[#8B98A5]">
                  {mode === 'login'
                    ? 'JWT + tenant RBAC session access.'
                    : 'Creates an isolated developer workspace automatically.'}
                </p>
              </div>
            </div>

            <div className="inline-flex rounded border border-[#1F2833] bg-[#0A0D10] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`rounded px-2.5 py-1 font-medium transition-colors ${mode === 'login'
                    ? 'bg-[#1B232D] text-[#A3E635]'
                    : 'text-[#8B98A5] hover:text-[#E6EDF3]'
                  }`}
              >
                Sign In
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`rounded px-2.5 py-1 font-medium transition-colors ${mode === 'register'
                    ? 'bg-[#1B232D] text-[#A3E635]'
                    : 'text-[#8B98A5] hover:text-[#E6EDF3]'
                  }`}
              >
                Register
              </button>
            </div>
          </div>

          {error && (
            <div
              role="alert"
              className="mb-4 rounded border border-rose-500/40 bg-rose-950/40 px-3 py-2 font-mono text-[11px] text-rose-200"
            >
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <label className="block text-xs text-[#9FB0C0]">
              Username
              <input
                required
                minLength={3}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="secadmin"
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-2 font-mono text-xs text-[#E6EDF3] placeholder-[#4B5563] focus:border-[#A3E635] focus:outline-none"
              />
            </label>

            {mode === 'register' && (
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs text-[#9FB0C0]">
                  Email
                  <input
                    required
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="dev@company.io"
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-2 font-mono text-xs text-[#E6EDF3] placeholder-[#4B5563] focus:border-[#A3E635] focus:outline-none"
                  />
                </label>
                <label className="block text-xs text-[#9FB0C0]">
                  Full Name
                  <input
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Mercer"
                    className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-2 text-xs text-[#E6EDF3] placeholder-[#4B5563] focus:border-[#A3E635] focus:outline-none"
                  />
                </label>
              </div>
            )}

            <label className="block text-xs text-[#9FB0C0]">
              Password
              <input
                required
                minLength={8}
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="mt-1 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-3 py-2 font-mono text-xs text-[#E6EDF3] placeholder-[#4B5563] focus:border-[#A3E635] focus:outline-none"
              />
            </label>

            <button
              type="submit"
              disabled={busy}
              className="mt-1 inline-flex w-full items-center justify-center gap-2 rounded bg-[#A3E635] px-4 py-2.5 text-xs font-semibold text-[#0A0D10] transition-colors hover:bg-[#BEF264] disabled:opacity-50"
            >
              <span>
                {busy
                  ? 'Authenticating...'
                  : mode === 'login'
                    ? 'Sign In to Control Plane'
                    : 'Create Account'}
              </span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </form>
        </section>
      </main>
    </div>
  );
}
