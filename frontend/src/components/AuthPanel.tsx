import { useState, type FormEvent } from 'react';
import { KeyRound, UserPlus } from 'lucide-react';
import { ApiClientError, sentinelApi, type AuthSession } from '../api/client';

interface AuthPanelProps {
  onAuthenticated: (session: AuthSession) => void;
}

export function AuthPanel({ onAuthenticated }: AuthPanelProps) {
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
    <section
      aria-label="Operator Authentication"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-6"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          {mode === 'login' ? (
            <KeyRound className="h-5 w-5 text-cyan-400" />
          ) : (
            <UserPlus className="h-5 w-5 text-cyan-400" />
          )}
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              {mode === 'login' ? 'Operator Sign In' : 'Register / First-Admin Bootstrap'}
            </h2>
            <p className="text-xs text-slate-400">
              {mode === 'login'
                ? 'Authenticate with JWT + RBAC credentials to manage target scope.'
                : 'First account bootstraps ADMINISTRATOR; subsequent registrations receive VIEWER.'}
            </p>
          </div>
        </div>
        <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-1 text-xs">
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setError(null);
            }}
            className={`rounded px-3 py-1 font-medium ${
              mode === 'login' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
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
            className={`rounded px-3 py-1 font-medium ${
              mode === 'register'
                ? 'bg-cyan-500/20 text-cyan-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Register
          </button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="grid gap-3 sm:grid-cols-2">
        <label className="text-xs text-slate-300">
          Username
          <input
            required
            minLength={3}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="secadmin"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
          />
        </label>

        {mode === 'register' && (
          <>
            <label className="text-xs text-slate-300">
              Email
              <input
                required
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="secadmin@sentinelx.local"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </label>
            <label className="text-xs text-slate-300">
              Full Name
              <input
                required
                minLength={2}
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Security Administrator"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </label>
          </>
        )}

        <label className="text-xs text-slate-300">
          Password
          <input
            required
            minLength={8}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Minimum 8 characters"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
          />
        </label>

        <div className="sm:col-span-2">
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {busy ? 'Submitting...' : mode === 'login' ? 'Sign In to Control Plane' : 'Create Account'}
          </button>
        </div>
      </form>
    </section>
  );
}
