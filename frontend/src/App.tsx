import { useEffect, useState } from 'react';
import {
  sentinelApi,
  type AuthSession,
  type DatabaseHealthSummary,
  type PlatformModuleDescriptor,
  type SystemStatusSummary,
} from './api/client';
import { AuthPanel } from './components/AuthPanel';
import { GovernanceWorkspace } from './components/GovernanceWorkspace';

export default function App() {
  const [backendStatus, setBackendStatus] = useState<'checking' | 'online' | 'offline'>('checking');
  const [statusMeta, setStatusMeta] = useState<SystemStatusSummary | null>(null);
  const [dbHealth, setDbHealth] = useState<DatabaseHealthSummary | null>(null);
  const [modules, setModules] = useState<PlatformModuleDescriptor[]>([]);
  const [session, setSession] = useState<AuthSession | null>(null);

  useEffect(() => {
    let active = true;
    sentinelApi
      .getSystemStatus()
      .then((status) => {
        if (!active) return;
        setStatusMeta(status);
        setBackendStatus('online');
        return Promise.allSettled([sentinelApi.getDatabaseHealth(), sentinelApi.getModules()]);
      })
      .then((extra) => {
        if (!active || !extra) return;
        if (extra[0].status === 'fulfilled') setDbHealth(extra[0].value);
        if (extra[1].status === 'fulfilled') setModules(extra[1].value);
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

  if (!session) {
    return (
      <AuthPanel
        onAuthenticated={setSession}
        backendStatus={backendStatus}
        statusMeta={statusMeta}
        dbHealth={dbHealth}
      />
    );
  }

  return (
    <GovernanceWorkspace
      session={session}
      backendStatus={backendStatus}
      statusMeta={statusMeta}
      dbHealth={dbHealth}
      modules={modules}
      onSignOut={() => void handleSignOut()}
    />
  );
}
