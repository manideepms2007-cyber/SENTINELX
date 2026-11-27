import { useEffect, useState } from 'react';
import { ShieldCheck, Cpu, FlaskConical, Lock, Server } from 'lucide-react';
import { API_BASE, sentinelApi, type AuthSession } from './api/client';
import { AuthPanel } from './components/AuthPanel';
import { GovernanceWorkspace } from './components/GovernanceWorkspace';

interface SystemStatusPayload {
  platform: string;
  version: string;
  architecture: string;
  currentPhase: string;
  strictAllowlistEnabled: boolean;
}

const MODULE_CARDS = [
  { name: 'Control Plane', stack: 'Java 21 / Spring Boot 3.5', phase: 'Phase 3 Active' },
  { name: 'QA Automation Engine', stack: 'Selenium / Playwright / REST Assured', phase: 'Phase 4 Target' },
  { name: 'Security & API Scanner', stack: 'Python 3.12 / ZAP / Semgrep / Trivy / Nmap', phase: 'Phase 5-7 Target' },
  { name: 'AI Intelligence Engine', stack: 'Scikit-learn / XGBoost / PyTorch', phase: 'Phase 8 Target' },
  { name: 'Forensics & Custody', stack: 'SHA-256 Chain-of-Custody', phase: 'Phase 9 Target' },
];

export default function App() {
  const [backendStatus, setBackendStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const [statusMeta, setStatusMeta] = useState<SystemStatusPayload | null>(null);
  const [session, setSession] = useState<AuthSession | null>(null);

  useEffect(() => {
    let active = true;
    fetch(`${API_BASE}/api/v1/system/status`)
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('Status check failed'))))
      .then((envelope) => {
        if (!active) return;
        setStatusMeta(envelope.data);
        setBackendStatus('online');
      })
      .catch(() => {
        if (!active) return;
        setBackendStatus('offline');
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleSignOut() {
    if (session) {
      try {
        await sentinelApi.logout(session.accessToken, session.refreshToken);
      } catch {
        // Clear local session even if backend token already expired.
      }
    }
    setSession(null);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-7 w-7 text-cyan-400" />
            <div>
              <h1 className="text-xl font-bold tracking-tight">SENTINELX</h1>
              <p className="text-xs text-slate-400">
                Autonomous Cybersecurity, Vulnerability Intelligence &amp; QA Platform
              </p>
            </div>
          </div>
          <span
            data-testid="backend-status-badge"
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${
              backendStatus === 'online'
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : backendStatus === 'checking'
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                  : 'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            <Server className="h-3.5 w-3.5" />
            Control Plane: {backendStatus.toUpperCase()}
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">
        <section className="rounded-xl border border-cyan-500/30 bg-cyan-950/20 p-4">
          <div className="flex items-start gap-3">
            <Lock className="mt-0.5 h-5 w-5 text-cyan-400" />
            <div>
              <h2 className="text-sm font-semibold text-cyan-200">
                Strict Authorized Scope Enforcement Active
              </h2>
              <p className="mt-1 text-xs text-slate-300">
                All QA probes and security assessments are restricted to explicitly allowlisted
                targets and isolated test environments (e.g., OWASP Juice Shop).
              </p>
            </div>
          </div>
        </section>

        {session ? (
          <GovernanceWorkspace session={session} onSignOut={() => void handleSignOut()} />
        ) : (
          <AuthPanel onAuthenticated={setSession} />
        )}

        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {MODULE_CARDS.map((mod) => (
            <article
              key={mod.name}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-5"
            >
              <div className="flex items-center justify-between">
                <h3 className="font-semibold text-slate-100">{mod.name}</h3>
                {mod.name.includes('AI') ? (
                  <Cpu className="h-4 w-4 text-violet-400" />
                ) : (
                  <FlaskConical className="h-4 w-4 text-cyan-400" />
                )}
              </div>
              <p className="mt-2 text-xs text-slate-400">{mod.stack}</p>
              <span className="mt-4 inline-block rounded bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-slate-300">
                {mod.phase}
              </span>
            </article>
          ))}
        </section>

        {statusMeta && (
          <section className="rounded-xl border border-slate-800 bg-slate-900/40 p-5 text-xs text-slate-300">
            <h3 className="mb-2 text-sm font-semibold text-slate-100">Live Backend Metadata</h3>
            <p>
              Version: <code>{statusMeta.version}</code> | Architecture:{' '}
              <code>{statusMeta.architecture}</code> | Phase: <code>{statusMeta.currentPhase}</code>
            </p>
          </section>
        )}
      </main>
    </div>
  );
}
