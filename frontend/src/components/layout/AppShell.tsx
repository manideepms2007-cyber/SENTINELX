import { useState, type FormEvent, type ReactNode } from 'react';
import {
  Activity,
  Bell,
  BookOpen,
  Bot,
  ChevronRight,
  Crosshair,
  Database,
  FileBarChart2,
  Gauge,
  HelpCircle,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Play,
  Plug,
  Plus,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
} from 'lucide-react';
import {
  type AuthSession,
  type DatabaseHealthSummary,
  type OrganizationSummary,
  type ProjectSummary,
  type SystemStatusSummary,
} from '../../api/client';
import { type NavViewId } from '../../data/platformCatalog';

interface AppShellProps {
  session: AuthSession;
  orgs: OrganizationSummary[];
  selectedOrgSlug: string;
  onSelectOrg: (slug: string) => void;
  onCreateOrg: (slug: string, name: string) => Promise<boolean>;
  projects: ProjectSummary[];
  selectedProject: string;
  onSelectProject: (key: string) => void;
  activeView: NavViewId;
  onNavigate: (view: NavViewId) => void;
  backendStatus: 'checking' | 'online' | 'offline';
  statusMeta: SystemStatusSummary | null;
  dbHealth: DatabaseHealthSummary | null;
  globalSearch: string;
  onGlobalSearchChange: (value: string) => void;
  recentEventCount: number;
  onQuickAssessment: () => void;
  onSignOut: () => void;
  children: ReactNode;
}

interface NavGroup {
  label: string;
  items: Array<{ id: NavViewId; label: string; icon: typeof LayoutDashboard; tag?: string }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Core Operations',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard },
      { id: 'targets', label: 'Targets', icon: Crosshair },
      { id: 'assessments', label: 'Assessments', icon: Play },
      { id: 'monitor', label: 'Live Monitor', icon: Activity },
    ],
  },
  {
    label: 'Security & QA',
    items: [
      { id: 'library', label: 'Test Library', icon: BookOpen },
      { id: 'findings', label: 'Findings', icon: ShieldAlert },
      { id: 'playground', label: 'Attack Playground', icon: Terminal },
      { id: 'ai', label: 'AI Security Copilot', icon: Sparkles, tag: 'AI' },
      { id: 'rag', label: 'RAG Security', icon: Database },
      { id: 'agents', label: 'Agent Security', icon: Bot },
      { id: 'score', label: 'Security Score', icon: Gauge },
    ],
  },
  {
    label: 'Governance',
    items: [
      { id: 'reports', label: 'Reports & Diff', icon: FileBarChart2 },
      { id: 'integrations', label: 'Integrations & CI', icon: Plug },
      { id: 'logs', label: 'Activity Logs', icon: ScrollText },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

const VIEW_LABELS: Record<NavViewId, string> = {
  overview: 'Overview',
  targets: 'Targets & Onboarding',
  assessments: 'Assessment Center',
  monitor: 'Live Assessment Monitor',
  library: 'Test Library',
  findings: 'Findings & Evidence',
  playground: 'Attack Playground',
  ai: 'AI Security Copilot · Threat, Fix & Optimize',
  rag: 'RAG Security',
  agents: 'AI Agent Security',
  score: 'Security Score Engine',
  reports: 'Report Center & Comparison',
  integrations: 'Integrations & Schedules',
  logs: 'Activity & Audit Logs',
  settings: 'Settings & Access Control',
};

export function AppShell({
  session,
  orgs,
  selectedOrgSlug,
  onSelectOrg,
  onCreateOrg,
  projects,
  selectedProject,
  onSelectProject,
  activeView,
  onNavigate,
  backendStatus,
  statusMeta,
  dbHealth,
  globalSearch,
  onGlobalSearchChange,
  recentEventCount,
  onQuickAssessment,
  onSignOut,
  children,
}: AppShellProps) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showNewOrg, setShowNewOrg] = useState(false);
  const [newOrgSlug, setNewOrgSlug] = useState('');
  const [newOrgName, setNewOrgName] = useState('');
  const [showHelpModal, setShowHelpModal] = useState(false);

  const activeOrg = orgs.find((o) => o.slug === selectedOrgSlug);

  async function handleNewOrgSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!newOrgSlug.trim() || !newOrgName.trim()) return;
    const created = await onCreateOrg(newOrgSlug.trim().toLowerCase(), newOrgName.trim());
    if (created) {
      setNewOrgSlug('');
      setNewOrgName('');
      setShowNewOrg(false);
    }
  }

  function handleNavClick(view: NavViewId) {
    onNavigate(view);
    setMobileOpen(false);
  }

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#10151B] text-[#CBD5E1]">
      <div className="flex h-14 items-center justify-between border-b border-[#1F2833] px-3.5">
        <div className="flex items-center gap-2.5 overflow-hidden">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#A3E635]/40 bg-[#A3E635]/10">
            <ShieldCheck className="h-4 w-4 text-[#A3E635]" />
          </div>
          {!collapsed && (
            <div className="truncate">
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-bold tracking-tight text-[#F8FAFC]">SENTINELX</span>
                <span className="rounded border border-[#2B3746] bg-[#151B22] px-1 py-0.2 font-mono text-[9px] text-[#A3E635]">
                  CORE
                </span>
              </div>
              <p className="truncate text-[10px] text-[#6E7B88]">Security &amp; QA Workbench</p>
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          aria-label="Close navigation menu"
          className="text-[#8B98A5] hover:text-[#E6EDF3] lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {!collapsed && (
        <div className="border-b border-[#1F2833] p-3">
          <div className="flex items-center justify-between text-[10px] font-medium uppercase tracking-wider text-[#6E7B88]">
            <span>Workspace</span>
            <button
              type="button"
              onClick={() => setShowNewOrg((prev) => !prev)}
              className="inline-flex items-center gap-0.5 text-[#A3E635] hover:text-[#BEF264]"
            >
              <Plus className="h-3 w-3" />
              New
            </button>
          </div>
          <select
            aria-label="Active Workspace Organization"
            value={selectedOrgSlug}
            onChange={(e) => onSelectOrg(e.target.value)}
            className="mt-1.5 w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1.5 font-mono text-[11px] text-[#E6EDF3] focus:border-[#A3E635] focus:outline-none"
          >
            {orgs.length === 0 && <option value="">Default Scope</option>}
            {orgs.map((o) => (
              <option key={o.id} value={o.slug}>
                {o.name} ({o.slug})
              </option>
            ))}
          </select>
          {activeOrg && (
            <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-[#6E7B88]">
              <span>Role: {activeOrg.callerRole}</span>
              <span>{activeOrg.planTier}</span>
            </div>
          )}
          {showNewOrg && (
            <form onSubmit={(e) => void handleNewOrgSubmit(e)} className="mt-2 space-y-1.5">
              <input
                required
                minLength={2}
                value={newOrgSlug}
                onChange={(e) => setNewOrgSlug(e.target.value)}
                placeholder="team-slug"
                className="w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 font-mono text-[11px] text-[#E6EDF3]"
              />
              <input
                required
                minLength={2}
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder="Team Name"
                className="w-full rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-1 text-[11px] text-[#E6EDF3]"
              />
              <button
                type="submit"
                className="w-full rounded bg-[#A3E635] px-2 py-1 text-[11px] font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
              >
                Create Workspace
              </button>
            </form>
          )}
        </div>
      )}

      <nav aria-label="Primary Sidebar Navigation" className="flex-1 space-y-4 overflow-y-auto px-2 py-3">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            {!collapsed && (
              <p className="mb-1 px-2 text-[10px] font-semibold uppercase tracking-wider text-[#5B6775]">
                {group.label}
              </p>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavClick(item.id)}
                    title={item.label}
                    className={`flex w-full items-center gap-2.5 rounded px-2.5 py-1.5 text-xs transition-colors ${
                      isActive
                        ? 'border-l-2 border-[#A3E635] bg-[#1B232D] font-semibold text-[#F8FAFC]'
                        : 'text-[#8B98A5] hover:bg-[#151B22] hover:text-[#E6EDF3]'
                    }`}
                  >
                    <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-[#A3E635]' : ''}`} />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-[#1F2833] p-3 text-[11px]">
        {!collapsed && (
          <div className="mb-2.5 flex items-center justify-between rounded border border-[#1F2833] bg-[#0A0D10] px-2.5 py-1.5 font-mono text-[10px]">
            <span className="flex items-center gap-1.5 text-[#9FB0C0]">
              <span
                className={`h-2 w-2 rounded-full ${
                  backendStatus === 'online' ? 'bg-[#A3E635]' : 'bg-rose-500'
                }`}
              />
              {backendStatus === 'online' ? 'Engine Ready' : 'Offline'}
            </span>
            <span className="text-[#6E7B88]">{statusMeta?.version?.split('-')[0] ?? '0.1.0'}</span>
          </div>
        )}
        <div className="flex items-center justify-between gap-2">
          {!collapsed && (
            <div className="min-w-0">
              <p className="truncate text-xs font-medium text-[#E6EDF3]">{session.user.fullName}</p>
              <p className="truncate font-mono text-[10px] text-[#8B98A5]">
                {session.user.username} · {activeOrg?.callerRole ?? session.user.role}
              </p>
            </div>
          )}
          <button
            type="button"
            onClick={onSignOut}
            title="Sign Out"
            aria-label="Sign Out"
            className="rounded border border-[#2B3746] p-1.5 text-[#8B98A5] hover:border-rose-500/40 hover:text-rose-300"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#0A0D10] text-[#E6EDF3]">
      <aside
        className={`hidden shrink-0 border-r border-[#1F2833] transition-all duration-150 lg:block ${
          collapsed ? 'w-16' : 'w-64'
        }`}
      >
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="w-64 border-r border-[#1F2833]">{sidebarContent}</div>
          <button
            type="button"
            aria-label="Dismiss mobile sidebar"
            className="flex-1 bg-black/70"
            onClick={() => setMobileOpen(false)}
          />
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-[#1F2833] bg-[#10151B]/95 px-4 backdrop-blur">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="rounded border border-[#2B3746] p-1.5 text-[#9FB0C0] hover:text-[#E6EDF3] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={() => setCollapsed((prev) => !prev)}
              aria-label="Toggle sidebar collapse"
              className="hidden rounded border border-[#2B3746] p-1.5 text-[#9FB0C0] hover:text-[#E6EDF3] lg:inline-flex"
            >
              {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
            </button>

            <div className="flex min-w-0 items-center gap-1.5 text-xs">
              <span className="hidden font-mono text-[#6E7B88] sm:inline">
                {selectedOrgSlug || 'sentinelx'}
              </span>
              <ChevronRight className="hidden h-3.5 w-3.5 text-[#4B5563] sm:inline" />
              <span className="truncate font-medium text-[#E6EDF3]">{VIEW_LABELS[activeView]}</span>
              {projects.length > 0 && (
                <>
                  <ChevronRight className="hidden h-3.5 w-3.5 text-[#4B5563] md:inline" />
                  <select
                    aria-label="Navbar Active Project"
                    value={selectedProject}
                    onChange={(e) => onSelectProject(e.target.value)}
                    className="hidden rounded border border-[#2B3746] bg-[#0A0D10] px-2 py-0.5 font-mono text-[11px] text-[#A3E635] focus:outline-none md:inline-block"
                  >
                    {projects.map((p) => (
                      <option key={p.id} value={p.projectKey}>
                        {p.projectKey}
                      </option>
                    ))}
                  </select>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative hidden md:block">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-[#6E7B88]" />
              <input
                value={globalSearch}
                onChange={(e) => onGlobalSearchChange(e.target.value)}
                placeholder="Filter targets, tests, findings..."
                aria-label="Global workspace search"
                className="w-56 rounded border border-[#2B3746] bg-[#0A0D10] py-1 pr-3 pl-8 text-xs text-[#E6EDF3] placeholder-[#5B6775] focus:border-[#A3E635] focus:outline-none"
              />
            </div>

            <button
              type="button"
              onClick={() => handleNavClick('logs')}
              aria-label="Activity notifications"
              className="relative rounded border border-[#2B3746] p-1.5 text-[#9FB0C0] hover:text-[#E6EDF3]"
            >
              <Bell className="h-4 w-4" />
              {recentEventCount > 0 && (
                <span className="absolute -top-1 -right-1 rounded-full bg-[#A3E635] px-1 font-mono text-[9px] font-bold text-[#0A0D10]">
                  {recentEventCount > 9 ? '9+' : recentEventCount}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setShowHelpModal(true)}
              aria-label="Open platform documentation quick reference"
              className="rounded border border-[#2B3746] p-1.5 text-[#9FB0C0] hover:text-[#E6EDF3]"
            >
              <HelpCircle className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={onQuickAssessment}
              className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
            >
              <Play className="h-3 w-3" />
              <span>Quick Assessment</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-5 p-4 sm:p-6">
          {children}
        </main>
      </div>

      {showHelpModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
        >
          <div className="w-full max-w-lg rounded-lg border border-[#2B3746] bg-[#151B22] p-5">
            <div className="flex items-center justify-between border-b border-[#1F2833] pb-3">
              <h3 className="text-sm font-semibold text-[#E6EDF3]">
                SENTINELX Platform Quick Guide
              </h3>
              <button
                type="button"
                onClick={() => setShowHelpModal(false)}
                className="text-[#8B98A5] hover:text-[#E6EDF3]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-3 space-y-2 text-xs text-[#9FB0C0]">
              <p>
                <strong className="text-[#E6EDF3]">1. Targets:</strong> Create a project and
                onboard your app URL or GitHub repository, then confirm ownership via challenge
                verification or Admin approval.
              </p>
              <p>
                <strong className="text-[#E6EDF3]">2. Assessments:</strong> Launch Black-box,
                White-box, or Full 10-category assessments or one-click Retests via the Assessment
                Center.
              </p>
              <p>
                <strong className="text-[#E6EDF3]">3. CI/CD Automation:</strong> Generate scoped{' '}
                <code>sx_live_*</code> API keys under Settings to trigger assessments from GitHub
                Actions or CLI.
              </p>
              {dbHealth && (
                <p className="pt-1 font-mono text-[11px] text-[#A3E635]">
                  Live Stores: PG={dbHealth.postgresql} · Redis={dbHealth.redis} · Mongo=
                  {dbHealth.mongodb} · Neo4j={dbHealth.neo4j}
                </p>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
