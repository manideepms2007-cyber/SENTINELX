import { useState } from 'react';
import { BookOpen, Play, ShieldAlert, Star } from 'lucide-react';
import {
  SECURITY_RISK_CATALOG,
  SECURITY_TEST_LIBRARY,
  type SecurityRiskItem,
  type SecurityTestCaseItem,
} from '../../data/platformCatalog';
import { Panel, StatusBadge } from '../ui/Primitives';

interface TestLibraryViewProps {
  globalSearch: string;
  onBuildSuiteAndOpenAssessments: (engineCategories: string[]) => void;
}

export function TestLibraryView({
  globalSearch,
  onBuildSuiteAndOpenAssessments,
}: TestLibraryViewProps) {
  const [activeTab, setActiveTab] = useState<'suites' | 'risks'>('suites');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [readinessFilter, setReadinessFilter] = useState<'ALL' | 'ACTIVE' | 'PREVIEW'>('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [riskDomainFilter, setRiskDomainFilter] = useState('ALL');
  const [riskSeverityFilter, setRiskSeverityFilter] = useState('ALL');
  const [selectedTest, setSelectedTest] = useState<SecurityTestCaseItem>(SECURITY_TEST_LIBRARY[0]);
  const [selectedRisk, setSelectedRisk] = useState<SecurityRiskItem>(SECURITY_RISK_CATALOG[0]);
  const [favorites, setFavorites] = useState<string[]>(['SX-API-005', 'SX-SSRF-006', 'SX-API-014']);
  const [selectedIds, setSelectedIds] = useState<string[]>([
    'SX-API-005',
    'SX-SSRF-006',
    'SX-DAST-009',
    'SX-API-015',
  ]);

  const categories = ['ALL', ...Array.from(new Set(SECURITY_TEST_LIBRARY.map((t) => t.category)))];
  const riskDomains = ['ALL', ...Array.from(new Set(SECURITY_RISK_CATALOG.map((r) => r.domain)))];

  const filteredTests = SECURITY_TEST_LIBRARY.filter((item) => {
    if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
    if (readinessFilter === 'ACTIVE' && item.status !== 'ACTIVE') return false;
    if (readinessFilter === 'PREVIEW' && item.status === 'ACTIVE') return false;
    if (riskFilter !== 'ALL' && item.risk !== riskFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.threatModel.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const displayedTest = filteredTests.find((t) => t.id === selectedTest.id) ?? filteredTests[0] ?? selectedTest;

  const filteredRisks = SECURITY_RISK_CATALOG.filter((risk) => {
    if (riskDomainFilter !== 'ALL' && risk.domain !== riskDomainFilter) return false;
    if (riskSeverityFilter !== 'ALL' && risk.severity !== riskSeverityFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        risk.name.toLowerCase().includes(q) ||
        risk.id.toLowerCase().includes(q) ||
        risk.standardRef.toLowerCase().includes(q) ||
        risk.cweId.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const displayedRisk = filteredRisks.find((r) => r.id === selectedRisk.id) ?? filteredRisks[0] ?? selectedRisk;

  function toggleFavorite(id: string) {
    setFavorites((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function toggleSuiteSelection(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function selectAllFilteredSuites() {
    const merged = Array.from(new Set([...selectedIds, ...filteredTests.map((t) => t.id)]));
    setSelectedIds(merged);
  }

  function resetSuiteFilters() {
    setCategoryFilter('ALL');
    setReadinessFilter('ALL');
    setRiskFilter('ALL');
  }

  function resetRiskFilters() {
    setRiskDomainFilter('ALL');
    setRiskSeverityFilter('ALL');
  }

  function launchSelectedSuite() {
    const mapped = SECURITY_TEST_LIBRARY.filter((t) => selectedIds.includes(t.id))
      .map((t) => t.engineCategory)
      .filter((v, i, arr) => arr.indexOf(v) === i);
    onBuildSuiteAndOpenAssessments(mapped.length ? mapped : ['SECURITY_TESTING', 'API_TESTING']);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#F8FAFC]">
            Security &amp; QA Test Library
          </h1>
          <p className="text-xs text-[#8B98A5]">
            {SECURITY_TEST_LIBRARY.length} OWASP Web/API/LLM test suites and{' '}
            {SECURITY_RISK_CATALOG.length} mapped application security risks across active QA,
            AppSec, and AI protection controls.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded border border-[#1F2833] bg-[#0A0D10] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setActiveTab('suites')}
              className={`rounded px-2.5 py-1 font-medium ${
                activeTab === 'suites' ? 'bg-[#1B232D] text-[#A3E635]' : 'text-[#8B98A5] hover:text-[#E6EDF3]'
              }`}
            >
              Test Suites ({filteredTests.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('risks')}
              className={`rounded px-2.5 py-1 font-medium ${
                activeTab === 'risks' ? 'bg-[#1B232D] text-[#A3E635]' : 'text-[#8B98A5] hover:text-[#E6EDF3]'
              }`}
            >
              Security Risks ({filteredRisks.length})
            </button>
          </div>
          <button
            type="button"
            onClick={launchSelectedSuite}
            className="inline-flex items-center gap-1.5 rounded bg-[#A3E635] px-3 py-1.5 text-xs font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
          >
            <Play className="h-3.5 w-3.5" />
            Build Suite ({selectedIds.length} Selected)
          </button>
        </div>
      </div>

      {activeTab === 'suites' ? (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title={`Test Catalog (${filteredTests.length})`}
            className="lg:col-span-7"
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Filter tests by availability"
                  value={readinessFilter}
                  onChange={(e) => setReadinessFilter(e.target.value as 'ALL' | 'ACTIVE' | 'PREVIEW')}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 text-[11px] text-[#E6EDF3]"
                >
                  <option value="ALL">All Suites</option>
                  <option value="ACTIVE">Production Active</option>
                  <option value="PREVIEW">Beta &amp; Preview</option>
                </select>
                <select
                  aria-label="Filter tests by severity"
                  value={riskFilter}
                  onChange={(e) => setRiskFilter(e.target.value)}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 text-[11px] text-[#E6EDF3]"
                >
                  <option value="ALL">All Risks</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
                <select
                  aria-label="Filter tests by category"
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 text-[11px] text-[#E6EDF3]"
                >
                  {categories.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
                {filteredTests.length > 0 && (
                  <button
                    type="button"
                    onClick={selectAllFilteredSuites}
                    className="rounded border border-[#2B3746] bg-[#151B22] px-2 py-1 text-[11px] text-[#CBD5E1] hover:border-[#A3E635]"
                  >
                    Select Filtered
                  </button>
                )}
              </div>
            }
          >
            {filteredTests.length === 0 ? (
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-4 text-center text-xs text-[#8B98A5]">
                <p>No test suites match the current filter combination.</p>
                <button
                  type="button"
                  onClick={resetSuiteFilters}
                  className="mt-2 rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#A3E635] hover:border-[#A3E635]"
                >
                  Reset Test Filters
                </button>
              </div>
            ) : (
              <div className="space-y-2">
                {filteredTests.map((item) => {
                  const isSelected = displayedTest.id === item.id;
                  const isFav = favorites.includes(item.id);
                  return (
                    <div
                      key={item.id}
                      className={`rounded border p-3 text-xs transition-colors ${
                        isSelected
                          ? 'border-[#A3E635]/60 bg-[#1B232D]'
                          : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => setSelectedTest(item)}
                          className="flex-1 text-left"
                        >
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[11px] text-[#A3E635]">{item.id}</span>
                            <span className="font-semibold text-[#F8FAFC]">{item.name}</span>
                          </div>
                          <p className="mt-1 text-[11px] text-[#8B98A5]">{item.description}</p>
                        </button>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => toggleFavorite(item.id)}
                            aria-label={`Favorite ${item.id}`}
                            className={`rounded p-1 ${isFav ? 'text-[#A3E635]' : 'text-[#5B6775]'}`}
                          >
                            <Star className="h-3.5 w-3.5" />
                          </button>
                          <input
                            type="checkbox"
                            aria-label={`Select ${item.id} for assessment`}
                            checked={selectedIds.includes(item.id)}
                            onChange={() => toggleSuiteSelection(item.id)}
                          />
                        </div>
                      </div>
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        <StatusBadge
                          label={item.risk}
                          tone={item.risk === 'CRITICAL' ? 'red' : item.risk === 'HIGH' ? 'orange' : 'amber'}
                        />
                        <StatusBadge label={item.category} tone="neutral" />
                        <StatusBadge
                          label={item.releaseTier}
                          tone={item.status === 'ACTIVE' ? 'lime' : item.status === 'BETA_READY' ? 'cyan' : 'violet'}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>

          <Panel
            title="Test Case Specification"
            subtitle={`Version ${displayedTest.version} · ${displayedTest.releaseTier} · Non-destructive authorized execution`}
            className="lg:col-span-5"
            actions={<BookOpen className="h-4 w-4 text-[#A3E635]" />}
          >
            <div className="space-y-3 text-xs">
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                <p className="font-mono text-[11px] text-[#A3E635]">{displayedTest.id}</p>
                <p className="mt-0.5 text-sm font-semibold text-[#F8FAFC]">{displayedTest.name}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Objective</p>
                <p className="mt-0.5 text-[#CBD5E1]">{displayedTest.objective}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Threat Model</p>
                <p className="mt-0.5 text-[#CBD5E1]">{displayedTest.threatModel}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Expected Secure Behavior</p>
                <p className="mt-0.5 text-emerald-300">{displayedTest.expectedSecureBehavior}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Detection Logic</p>
                <p className="mt-0.5 font-mono text-[11px] text-[#9FB0C0]">
                  {displayedTest.detectionLogic}
                </p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Applicable Targets</p>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {displayedTest.targets.map((t) => (
                    <StatusBadge key={t} label={t} tone="cyan" />
                  ))}
                </div>
              </div>
            </div>
          </Panel>
        </div>
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <Panel
            title={`Application Security Risk Registry (${filteredRisks.length})`}
            subtitle="Mapped across OWASP Web/API/LLM Top 10 and platform controls"
            className="lg:col-span-7"
            actions={
              <div className="flex flex-wrap gap-2">
                <select
                  aria-label="Filter risks by domain"
                  value={riskDomainFilter}
                  onChange={(e) => setRiskDomainFilter(e.target.value)}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 text-[11px] text-[#E6EDF3]"
                >
                  {riskDomains.map((dom) => (
                    <option key={dom} value={dom}>
                      {dom}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Filter risks by severity"
                  value={riskSeverityFilter}
                  onChange={(e) => setRiskSeverityFilter(e.target.value)}
                  className="rounded border border-[#2B3746] bg-[#0A0D10] px-2.5 py-1 text-[11px] text-[#E6EDF3]"
                >
                  <option value="ALL">ALL SEVERITIES</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
              </div>
            }
          >
            {filteredRisks.length === 0 ? (
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-4 text-center text-xs text-[#8B98A5]">
                <p>No security risks match the selected domain or severity filter.</p>
                <button
                  type="button"
                  onClick={resetRiskFilters}
                  className="mt-2 rounded border border-[#2B3746] bg-[#151B22] px-2.5 py-1 text-[11px] text-[#A3E635] hover:border-[#A3E635]"
                >
                  Reset Risk Filters
                </button>
              </div>
            ) : (
              <div className="space-y-2">
                {filteredRisks.map((risk) => (
                  <button
                    key={risk.id}
                    type="button"
                    onClick={() => setSelectedRisk(risk)}
                    className={`w-full rounded border p-3 text-left text-xs transition-colors ${
                      displayedRisk.id === risk.id
                        ? 'border-[#A3E635]/60 bg-[#1B232D]'
                        : 'border-[#1F2833] bg-[#10151B] hover:border-[#2B3746]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[#A3E635]">
                        {risk.id} · {risk.standardRef}
                      </span>
                      <div className="flex gap-1.5">
                        <StatusBadge
                          label={risk.severity}
                          tone={risk.severity === 'CRITICAL' ? 'red' : risk.severity === 'HIGH' ? 'orange' : 'amber'}
                        />
                        <StatusBadge label={risk.capabilityStatus} tone="violet" />
                      </div>
                    </div>
                    <p className="mt-1 font-semibold text-[#F8FAFC]">{risk.name}</p>
                    <p className="mt-1 text-[11px] text-[#8B98A5]">{risk.description}</p>
                  </button>
                ))}
              </div>
            )}
          </Panel>

          <Panel
            title="Security Risk Profile & Mitigation"
            subtitle={`${displayedRisk.domain} · ${displayedRisk.cweId}`}
            className="lg:col-span-5"
            actions={<ShieldAlert className="h-4 w-4 text-rose-400" />}
          >
            <div className="space-y-3 text-xs">
              <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
                <p className="font-mono text-[11px] text-[#A3E635]">
                  {displayedRisk.id} · {displayedRisk.standardRef}
                </p>
                <p className="mt-0.5 text-sm font-semibold text-[#F8FAFC]">{displayedRisk.name}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Attack Vector</p>
                <p className="mt-0.5 text-[#CBD5E1]">{displayedRisk.attackVector}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Recommended Mitigation</p>
                <p className="mt-0.5 text-emerald-300">{displayedRisk.mitigation}</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Mapped Engine Suite</p>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <StatusBadge label={displayedRisk.engineCategory} tone="cyan" />
                  <button
                    type="button"
                    onClick={() => onBuildSuiteAndOpenAssessments([displayedRisk.engineCategory])}
                    className="inline-flex items-center gap-1 rounded bg-[#A3E635] px-2.5 py-1 text-[11px] font-semibold text-[#0A0D10] hover:bg-[#BEF264]"
                  >
                    <Play className="h-3 w-3" /> Test Category
                  </button>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
