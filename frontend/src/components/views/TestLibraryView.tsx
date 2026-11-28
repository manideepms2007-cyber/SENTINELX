import { useState } from 'react';
import { BookOpen, Play, Star } from 'lucide-react';
import { SECURITY_TEST_LIBRARY, type SecurityTestCaseItem } from '../../data/platformCatalog';
import { Panel, StatusBadge } from '../ui/Primitives';

interface TestLibraryViewProps {
  globalSearch: string;
  onBuildSuiteAndOpenAssessments: (engineCategories: string[]) => void;
}

export function TestLibraryView({
  globalSearch,
  onBuildSuiteAndOpenAssessments,
}: TestLibraryViewProps) {
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [selectedTest, setSelectedTest] = useState<SecurityTestCaseItem>(SECURITY_TEST_LIBRARY[0]);
  const [favorites, setFavorites] = useState<string[]>(['SX-API-005', 'SX-SSRF-006']);
  const [selectedIds, setSelectedIds] = useState<string[]>(['SX-API-005', 'SX-SSRF-006', 'SX-LLM-001']);

  const categories = ['ALL', ...Array.from(new Set(SECURITY_TEST_LIBRARY.map((t) => t.category)))];

  const filtered = SECURITY_TEST_LIBRARY.filter((item) => {
    if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
    if (globalSearch.trim()) {
      const q = globalSearch.trim().toLowerCase();
      return (
        item.name.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    }
    return true;
  });

  function toggleFavorite(id: string) {
    setFavorites((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  function toggleSuiteSelection(id: string) {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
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
            Controlled AI Red-Team, OWASP LLM Top 10, API BOLA/SSRF, and QA automation test cases.
          </p>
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

      <div className="grid gap-4 lg:grid-cols-12">
        <Panel
          title={`Test Catalog (${filtered.length})`}
          className="lg:col-span-7"
          actions={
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
          }
        >
          <div className="space-y-2">
            {filtered.map((item) => {
              const isSelected = selectedTest.id === item.id;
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
                      label={item.status === 'ACTIVE' ? 'ACTIVE' : 'PHASE 4-6'}
                      tone={item.status === 'ACTIVE' ? 'lime' : 'cyan'}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>

        <Panel
          title="Test Case Specification"
          subtitle={`Version ${selectedTest.version} · Non-destructive authorized execution`}
          className="lg:col-span-5"
          actions={<BookOpen className="h-4 w-4 text-[#A3E635]" />}
        >
          <div className="space-y-3 text-xs">
            <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-3">
              <p className="font-mono text-[11px] text-[#A3E635]">{selectedTest.id}</p>
              <p className="mt-0.5 text-sm font-semibold text-[#F8FAFC]">{selectedTest.name}</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Objective</p>
              <p className="mt-0.5 text-[#CBD5E1]">{selectedTest.objective}</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Threat Model</p>
              <p className="mt-0.5 text-[#CBD5E1]">{selectedTest.threatModel}</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Expected Secure Behavior</p>
              <p className="mt-0.5 text-emerald-300">{selectedTest.expectedSecureBehavior}</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Detection Logic</p>
              <p className="mt-0.5 font-mono text-[11px] text-[#9FB0C0]">
                {selectedTest.detectionLogic}
              </p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase text-[#6E7B88]">Applicable Targets</p>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {selectedTest.targets.map((t) => (
                  <StatusBadge key={t} label={t} tone="cyan" />
                ))}
              </div>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}
