import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Briefcase,
  Clock,
  Database,
  FileText,
  GitFork,
  Globe,
  LayoutDashboard,
  Link2,
  LogIn,
  LogOut,
  Mail,
  MapPin,
  Menu,
  Network,
  PlusCircle,
  Server,
  Settings,
  Shield,
  Sparkles,
  UserSearch,
  X,
} from 'lucide-react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import { AiAssistantPage } from './components/AiAssistantPage';
import { CaseManagementPage } from './components/CaseManagementPage';
import { CorrelationAnalysisPage } from './components/CorrelationAnalysisPage';
import { DashboardPage } from './components/DashboardPage';
import { ErrorBoundary } from './components/ErrorBoundary';
import { EvidenceCentrePage } from './components/EvidenceCentrePage';
import { GeospatialMapPage } from './components/GeospatialMapPage';
import { ModuleInvestigationPage } from './components/ModuleInvestigationPage';
import { NewInvestigationPage } from './components/NewInvestigationPage';
import { ReportsPage } from './components/ReportsPage';
import { SettingsPage } from './components/SettingsPage';
import { SourceManagementPage } from './components/SourceManagementPage';
import { TimelinePage } from './components/TimelinePage';
import {
  listUserCorrelations,
  saveCorrelationToFirestore,
} from './lib/correlationRepo';
import { auth, googleProvider, testFirestoreConnection } from './lib/firebase';
import {
  ensureUserProfile,
  listUserInvestigations,
  saveInvestigationToFirestore,
} from './lib/investigationsRepo';
import {
  fetchCapabilities,
  savedCorrelationToGraphResult,
  savedRecordToInvestigationResult,
  synthesizeWorkspace,
  type BackendCapabilities,
  type WorkspaceSynthesisPayload,
} from './lib/osintApi';
import {
  loadAnalystSettings,
  listEvidenceDecisions,
  listMonitorWatches,
  listResolutionDecisions,
  listUserCases,
  saveEvidenceDecision,
  saveResolutionDecision,
  type EvidenceDecisionRecord,
  type ResolutionDecisionRecord,
} from './lib/workspaceRepo';
import type {
  AnalystSettings,
  CorrelationGraphResult,
  CorrelationSeed,
  EntityResolutionStatus,
  EvidenceVerificationStatus,
  InvestigationCaseRecord,
  InvestigationResult,
  MonitoringWatch,
  SavedCorrelationRecord,
  SavedInvestigationRecord,
  TargetType,
} from './types/osint';

export type PageId =
  | 'dashboard'
  | 'new_investigation'
  | 'username'
  | 'email'
  | 'domain'
  | 'ip'
  | 'url'
  | 'correlation'
  | 'evidence'
  | 'timeline'
  | 'geospatial'
  | 'ai_assistant'
  | 'cases'
  | 'reports'
  | 'sources'
  | 'settings';

const NAV_GROUPS: Array<{
  heading: string;
  items: Array<{
    id: PageId;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }>;
}> = [
  {
    heading: 'Core',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'new_investigation', label: 'New Investigation', icon: PlusCircle },
    ],
  },
  {
    heading: 'Investigate',
    items: [
      { id: 'username', label: 'Username Intelligence', icon: UserSearch },
      { id: 'email', label: 'Email Intelligence', icon: Mail },
      { id: 'domain', label: 'Domain Intelligence', icon: Globe },
      { id: 'ip', label: 'IP Intelligence', icon: Network },
      { id: 'url', label: 'URL Intelligence', icon: Link2 },
    ],
  },
  {
    heading: 'Analyse & Visualise',
    items: [
      { id: 'correlation', label: 'Correlation Analysis', icon: GitFork },
      { id: 'evidence', label: 'Evidence Centre', icon: Database },
      { id: 'timeline', label: 'Investigation Timeline', icon: Clock },
      { id: 'geospatial', label: 'Geospatial Intelligence', icon: MapPin },
      { id: 'ai_assistant', label: 'AI Investigation Assistant', icon: Sparkles },
    ],
  },
  {
    heading: 'Operations',
    items: [
      { id: 'cases', label: 'Case Management', icon: Briefcase },
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'sources', label: 'Source Management', icon: Server },
      { id: 'settings', label: 'Settings', icon: Settings },
    ],
  },
];

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items);

const EMPTY_SYNTHESIS: WorkspaceSynthesisPayload = {
  generatedAt: new Date().toISOString(),
  evidence: [],
  timeline: [],
  geoObservations: [],
  resolutionCandidates: [],
  qualityAssessment: {
    generatedAt: new Date().toISOString(),
    overallHealthScore: 100,
    duplicateCount: 0,
    conflictCount: 0,
    staleCount: 0,
    unverifiedCount: 0,
    missingSourceCount: 0,
    warnings: [],
  },
};

function OsintxShell() {
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [capabilities, setCapabilities] = useState<BackendCapabilities | null>(null);
  const [settings, setSettings] = useState<AnalystSettings>(() => loadAnalystSettings());

  const [savedRecords, setSavedRecords] = useState<SavedInvestigationRecord[]>([]);
  const [savedCorrelations, setSavedCorrelations] = useState<SavedCorrelationRecord[]>([]);
  const [sessionResults, setSessionResults] = useState<InvestigationResult[]>([]);
  const [sessionGraphs, setSessionGraphs] = useState<CorrelationGraphResult[]>([]);

  const [activeResult, setActiveResult] = useState<InvestigationResult | null>(null);
  const [pendingQuery, setPendingQuery] = useState<{
    type: TargetType;
    query: string;
    nonce: number;
  } | null>(null);
  const [pendingCorrelationSeeds, setPendingCorrelationSeeds] = useState<{
    seeds: CorrelationSeed[];
    nonce: number;
  } | null>(null);
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);

  // Unified Workspace Synthesis + Analyst Decisions + Cases & Monitors
  const [synthesis, setSynthesis] = useState<WorkspaceSynthesisPayload>(EMPTY_SYNTHESIS);
  const [isSynthesizing, setIsSynthesizing] = useState(false);
  const [evidenceDecisions, setEvidenceDecisions] = useState<EvidenceDecisionRecord[]>([]);
  const [resolutionDecisions, setResolutionDecisions] = useState<ResolutionDecisionRecord[]>([]);
  const [cases, setCases] = useState<InvestigationCaseRecord[]>([]);
  const [monitors, setMonitors] = useState<MonitoringWatch[]>([]);
  const [mapsQuotaExceeded, setMapsQuotaExceeded] = useState(false);

  useEffect(() => {
    const handleQuotaExceeded = () => setMapsQuotaExceeded(true);
    window.addEventListener('gmp-quota-exceeded', handleQuotaExceeded);
    return () => window.removeEventListener('gmp-quota-exceeded', handleQuotaExceeded);
  }, []);

  const refreshSavedInvestigations = useCallback(async (uid: string) => {
    const [records, correlations, userCases, userMonitors, evDecs, resDecs] = await Promise.all([
      listUserInvestigations(uid),
      listUserCorrelations(uid).catch(() => [] as SavedCorrelationRecord[]),
      listUserCases(uid).catch(() => [] as InvestigationCaseRecord[]),
      listMonitorWatches(uid).catch(() => [] as MonitoringWatch[]),
      listEvidenceDecisions(uid).catch(() => [] as EvidenceDecisionRecord[]),
      listResolutionDecisions(uid).catch(() => [] as ResolutionDecisionRecord[]),
    ]);
    setSavedRecords(records);
    setSavedCorrelations(correlations);
    setCases(userCases);
    setMonitors(userMonitors);
    setEvidenceDecisions(evDecs);
    setResolutionDecisions(resDecs);
  }, []);

  useEffect(() => {
    testFirestoreConnection();
    fetchCapabilities()
      .then(setCapabilities)
      .catch(() => setCapabilities(null));

    const unsubscribe = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setAuthReady(true);
      if (nextUser) {
        try {
          await ensureUserProfile(nextUser);
          await refreshSavedInvestigations(nextUser.uid);
        } catch (err) {
          console.error('Failed to sync user profile or workspace collections:', err);
        }
      } else {
        setSavedRecords([]);
        setSavedCorrelations([]);
        setCases([]);
        setMonitors([]);
        setEvidenceDecisions([]);
        setResolutionDecisions([]);
      }
    });

    return () => unsubscribe();
  }, [refreshSavedInvestigations]);

  const workspaceInvestigations = useMemo(() => {
    const map = new Map<string, InvestigationResult>();
    for (const s of sessionResults) {
      map.set(s.id, s);
    }
    for (const rec of savedRecords) {
      if (!map.has(rec.id)) {
        const converted = savedRecordToInvestigationResult(rec);
        if (converted) map.set(rec.id, converted);
      }
    }
    return [...map.values()].slice(0, 40);
  }, [sessionResults, savedRecords]);

  const workspaceGraphs = useMemo(() => {
    const map = new Map<string, CorrelationGraphResult>();
    for (const g of sessionGraphs) {
      map.set(g.id, g);
    }
    for (const rec of savedCorrelations) {
      if (!map.has(rec.id)) {
        map.set(rec.id, savedCorrelationToGraphResult(rec));
      }
    }
    return [...map.values()].slice(0, 10);
  }, [sessionGraphs, savedCorrelations]);

  const runWorkspaceSynthesis = useCallback(async () => {
    if (workspaceInvestigations.length === 0 && workspaceGraphs.length === 0) {
      setSynthesis(EMPTY_SYNTHESIS);
      return;
    }
    setIsSynthesizing(true);
    try {
      const next = await synthesizeWorkspace({
        investigations: workspaceInvestigations,
        graphs: workspaceGraphs,
      });
      setSynthesis(next);
    } catch (err) {
      console.error('Workspace synthesis failed:', err);
    } finally {
      setIsSynthesizing(false);
    }
  }, [workspaceInvestigations, workspaceGraphs]);

  useEffect(() => {
    runWorkspaceSynthesis();
  }, [runWorkspaceSynthesis]);

  // Apply persisted Firestore analyst overrides cleanly over synthesized Evidence & Resolutions
  const mergedEvidence = useMemo(() => {
    const decMap = new Map(evidenceDecisions.map((d) => [d.evidenceId, d]));
    return synthesis.evidence.map((ev) => {
      const override = decMap.get(ev.id);
      if (!override) return ev;
      return {
        ...ev,
        verificationStatus: override.verificationStatus,
        analystNote: override.analystNote || ev.analystNote,
      };
    });
  }, [synthesis.evidence, evidenceDecisions]);

  const mergedResolutions = useMemo(() => {
    const decMap = new Map(resolutionDecisions.map((d) => [d.candidateId, d]));
    return synthesis.resolutionCandidates.map((cand) => {
      const override = decMap.get(cand.id);
      if (!override) return cand;
      return {
        ...cand,
        status: override.status,
        analystNote: override.analystNote || cand.analystNote,
        reviewedAt: override.updatedAt,
      };
    });
  }, [synthesis.resolutionCandidates, resolutionDecisions]);

  const handleSignIn = async () => {
    setAuthError(null);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google sign-in failed.');
    }
  };

  const handleSignOut = async () => {
    await signOut(auth);
  };

  const handleResultReady = (result: InvestigationResult) => {
    setActiveResult(result);
    setSessionResults((prev) => [result, ...prev.filter((r) => r.id !== result.id)].slice(0, 30));
  };

  const handleGraphReady = (graph: CorrelationGraphResult) => {
    setSessionGraphs((prev) => [graph, ...prev.filter((g) => g.id !== graph.id)].slice(0, 10));
  };

  const handleSaveResult = async (result: InvestigationResult) => {
    if (!user) return;
    const saved = await saveInvestigationToFirestore(user, result);
    setSavedRecords((prev) => [saved, ...prev.filter((r) => r.id !== saved.id)]);
  };

  const handleSaveCorrelation = async (graph: CorrelationGraphResult) => {
    if (!user) return;
    const saved = await saveCorrelationToFirestore(user, graph);
    setSavedCorrelations((prev) => [saved, ...prev.filter((r) => r.id !== saved.id)]);
  };

  const handleQuickInvestigate = (type: TargetType, target: string) => {
    setPendingQuery({ type, query: target, nonce: Date.now() });
    setActivePage(type);
    setMobileMenuOpen(false);
  };

  const handleSaveEvidenceDecision = async (
    evidenceId: string,
    status: EvidenceVerificationStatus,
    note: string
  ) => {
    if (!user) return;
    const saved = await saveEvidenceDecision(user, evidenceId, status, note);
    setEvidenceDecisions((prev) => [saved, ...prev.filter((d) => d.evidenceId !== evidenceId)]);
  };

  const handleSaveResolutionDecision = async (
    candidateId: string,
    status: EntityResolutionStatus,
    note: string
  ) => {
    if (!user) return;
    const saved = await saveResolutionDecision(user, candidateId, status, note);
    setResolutionDecisions((prev) => [saved, ...prev.filter((d) => d.candidateId !== candidateId)]);
  };

  const savedIds = new Set(savedRecords.map((r) => r.id));
  const activeNavTitle = ALL_NAV_ITEMS.find((i) => i.id === activePage)?.label || 'Dashboard';

  const renderNavLinks = (closeOnSelect: boolean) => (
    <nav className="flex-1 p-3 space-y-4 overflow-y-auto" aria-label="Primary Navigation">
      {NAV_GROUPS.map((group) => (
        <div key={group.heading} className="space-y-1">
          <div className="px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            {group.heading}
          </div>
          {group.items.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActivePage(item.id);
                  if (closeOnSelect) setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/15 text-blue-300 border border-blue-500/30'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-[#131C33]/60 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-400'}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </div>
      ))}
    </nav>
  );

  return (
    <div className="min-h-screen bg-[#060913] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-[#0A0F1E] border-r border-[#1E2945] h-screen sticky top-0">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-[#1E2945] shrink-0">
          <Shield className="w-5 h-5 text-blue-400 shrink-0" />
          <span className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap">
            OSINTX
          </span>
        </div>

        {renderNavLinks(false)}

        <div className="p-4 border-t border-[#1E2945] space-y-1.5 text-[11px] text-slate-400 shrink-0">
          <div className="font-medium text-slate-300">Public OSINT Policy</div>
          <p className="leading-relaxed">
            Strictly public metadata, DNS, RDAP, TLS, and permitted APIs. Zero private account access.
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative z-10 w-64 bg-[#0A0F1E] border-r border-[#1E2945] flex flex-col h-full">
            <div className="h-16 px-5 flex items-center justify-between border-b border-[#1E2945] shrink-0">
              <div className="flex items-center gap-2.5">
                <Shield className="w-5 h-5 text-blue-400" />
                <span className="font-display text-lg font-bold text-slate-100">OSINTX</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-100"
                aria-label="Close navigation menu"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {renderNavLinks(true)}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {mapsQuotaExceeded && (
          <div className="bg-amber-50 border-b border-amber-200 text-amber-900 px-4 py-2.5 text-xs md:text-sm text-center sticky top-0 z-50 shadow-sm">
            <span>
              Google Maps Platform quota reached. If you are the app owner, visit{' '}
              <a
                href="https://developers.google.com/maps/ai/ai-studio?utm_campaign=gmp_mcp_codeassist_v1_aistudio#quota_exceeded_errors"
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-semibold text-amber-950 hover:text-amber-800"
              >
                maps developer site
              </a>{' '}
              for instructions to update your account.
            </span>
          </div>
        )}
        <header className="h-16 px-4 sm:px-6 bg-[#0A0F1E]/90 border-b border-[#1E2945] flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 rounded-lg text-slate-300 hover:bg-[#131C33]"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-slate-400 truncate">
              <span className="text-slate-200 font-medium">OSINTX</span>
              <span className="mx-2 text-slate-600">/</span>
              <span>{activeNavTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {!authReady ? (
              <span className="text-xs text-slate-400">Checking session...</span>
            ) : user ? (
              <div className="flex items-center gap-3">
                <span className="hidden sm:inline text-xs text-slate-300 truncate max-w-[180px]">
                  {user.displayName || user.email}
                </span>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-[#243254] hover:border-slate-500 text-slate-200 transition-colors whitespace-nowrap"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={handleSignIn}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap"
              >
                <LogIn className="w-3.5 h-3.5" />
                Sign In with Google
              </button>
            )}
          </div>
        </header>

        {authError && (
          <div className="mx-4 sm:mx-6 mt-4 bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-2.5 text-xs text-red-200">
            {authError}
          </div>
        )}

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardPage
              capabilities={capabilities}
              savedRecords={savedRecords}
              sessionResults={sessionResults}
              evidenceCount={mergedEvidence.length}
              qualityScore={synthesis.qualityAssessment.overallHealthScore}
              casesCount={cases.length}
              monitorsCount={monitors.length}
              isAuthenticated={Boolean(user)}
              onQuickInvestigate={handleQuickInvestigate}
              onNavigateModule={(mod) => setActivePage(mod)}
              onNavigateWorkspace={(page) => setActivePage(page)}
              onOpenCorrelation={() => setActivePage('correlation')}
              onOpenReport={(id) => {
                setSelectedReportId(id);
                setActivePage('reports');
              }}
              onSignIn={handleSignIn}
            />
          )}

          {activePage === 'new_investigation' && (
            <NewInvestigationPage
              defaultUsernameScope={settings.defaultUsernameScope}
              onResultReady={handleResultReady}
              onOpenModuleWithQuery={handleQuickInvestigate}
              onLaunchCorrelation={(seeds) => {
                setPendingCorrelationSeeds({ seeds, nonce: Date.now() });
                setActivePage('correlation');
              }}
            />
          )}

          {(activePage === 'domain' ||
            activePage === 'ip' ||
            activePage === 'url' ||
            activePage === 'email' ||
            activePage === 'username') && (
            <ModuleInvestigationPage
              targetType={activePage}
              pendingQuery={pendingQuery}
              activeResult={activeResult}
              isAuthenticated={Boolean(user)}
              savedIds={savedIds}
              onConsumedPendingQuery={() => setPendingQuery(null)}
              onResultReady={handleResultReady}
              onSaveResult={handleSaveResult}
              onSignInRequest={handleSignIn}
            />
          )}

          {activePage === 'correlation' && (
            <CorrelationAnalysisPage
              sessionResults={sessionResults}
              savedRecords={savedRecords}
              savedCorrelations={savedCorrelations}
              isAuthenticated={Boolean(user)}
              pendingSeeds={pendingCorrelationSeeds}
              onConsumedPendingSeeds={() => setPendingCorrelationSeeds(null)}
              onGraphReady={handleGraphReady}
              onSaveCorrelation={handleSaveCorrelation}
              onSignInRequest={handleSignIn}
            />
          )}

          {activePage === 'evidence' && (
            <EvidenceCentrePage
              evidence={mergedEvidence}
              resolutionCandidates={mergedResolutions}
              qualityAssessment={synthesis.qualityAssessment}
              isSynthesizing={isSynthesizing}
              isAuthenticated={Boolean(user)}
              onRefreshWorkspace={runWorkspaceSynthesis}
              onSaveEvidenceDecision={handleSaveEvidenceDecision}
              onSaveResolutionDecision={handleSaveResolutionDecision}
              onSignInRequest={handleSignIn}
            />
          )}

          {activePage === 'timeline' && <TimelinePage timeline={synthesis.timeline} />}

          {activePage === 'geospatial' && (
            <GeospatialMapPage
              observations={synthesis.geoObservations}
              evidence={mergedEvidence}
            />
          )}

          {activePage === 'ai_assistant' && (
            <AiAssistantPage
              investigations={workspaceInvestigations}
              graphs={workspaceGraphs}
              evidence={mergedEvidence}
              activeCaseTitle={cases[0]?.title}
            />
          )}

          {activePage === 'cases' && (
            <CaseManagementPage
              user={user}
              cases={cases}
              monitors={monitors}
              investigations={workspaceInvestigations}
              graphs={workspaceGraphs}
              evidence={mergedEvidence}
              defaultMonitorIntervalMinutes={settings.defaultMonitorIntervalMinutes}
              onRefreshCasesAndMonitors={async () => {
                if (user) await refreshSavedInvestigations(user.uid);
              }}
              onSignIn={handleSignIn}
            />
          )}

          {activePage === 'reports' && (
            <ReportsPage
              user={user}
              savedRecords={savedRecords}
              sessionResults={sessionResults}
              workspaceInvestigations={workspaceInvestigations}
              workspaceGraphs={workspaceGraphs}
              evidence={mergedEvidence}
              selectedRecordId={selectedReportId}
              onSelectRecord={setSelectedReportId}
              onRefreshSaved={async () => {
                if (user) await refreshSavedInvestigations(user.uid);
              }}
              onSignIn={handleSignIn}
            />
          )}

          {activePage === 'sources' && <SourceManagementPage />}

          {activePage === 'settings' && (
            <SettingsPage
              user={user}
              settings={settings}
              onUpdateSettings={setSettings}
              onSignIn={handleSignIn}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <OsintxShell />
    </ErrorBoundary>
  );
}
