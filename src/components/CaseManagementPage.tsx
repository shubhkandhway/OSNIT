import React, { useEffect, useMemo, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Activity,
  Bell,
  Briefcase,
  Check,
  Download,
  ExternalLink,
  FolderPlus,
  History,
  Loader2,
  Lock,
  Pause,
  Play,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import {
  fetchCasePdfBlob,
  fetchHistoricalIntelligence,
  runProtectedMonitorCheck,
  triggerFileDownload,
} from '../lib/osintApi';
import {
  acknowledgeMonitorAlert,
  appendCaseAuditLog,
  createCaseRecord,
  createMonitorAlert,
  createMonitorWatch,
  deleteCaseRecord,
  deleteMonitorWatch,
  listCaseAuditLogs,
  listWatchAlerts,
  updateCaseRecord,
  updateMonitorWatch,
} from '../lib/workspaceRepo';
import type {
  CaseAuditEntry,
  CaseStatus,
  CorrelationGraphResult,
  EvidenceItem,
  HistoricalLookupResult,
  InvestigationCaseRecord,
  InvestigationResult,
  MonitoringAlert,
  MonitoringWatch,
  TargetType,
} from '../types/osint';

interface CaseManagementPageProps {
  user: User | null;
  cases: InvestigationCaseRecord[];
  monitors: MonitoringWatch[];
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
  evidence: EvidenceItem[];
  defaultMonitorIntervalMinutes: number;
  onRefreshCasesAndMonitors: () => Promise<void>;
  onSignIn: () => void;
}

function isSafeHttpUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function CaseManagementPage({
  user,
  cases,
  monitors,
  investigations,
  graphs,
  evidence,
  defaultMonitorIntervalMinutes,
  onRefreshCasesAndMonitors,
  onSignIn,
}: CaseManagementPageProps) {
  const [activeTab, setActiveTab] = useState<'cases' | 'historical' | 'monitoring'>('cases');

  // Cases State
  const [newTitle, setNewTitle] = useState('');
  const [newObjective, setNewObjective] = useState('');
  const [newPriority, setNewPriority] = useState<InvestigationCaseRecord['priority']>('medium');
  const [newTags, setNewTags] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [editStatus, setEditStatus] = useState<CaseStatus>('open');
  const [editPriority, setEditPriority] = useState<InvestigationCaseRecord['priority']>('medium');
  const [editObjective, setEditObjective] = useState('');
  const [savingCase, setSavingCase] = useState(false);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [auditLogs, setAuditLogs] = useState<CaseAuditEntry[]>([]);
  const [loadingAudit, setLoadingAudit] = useState(false);

  // Historical Diff State
  const [histTarget, setHistTarget] = useState('');
  const [histType, setHistType] = useState<'domain' | 'url'>('domain');
  const [histLoading, setHistLoading] = useState(false);
  const [histError, setHistError] = useState<string | null>(null);
  const [histResult, setHistResult] = useState<HistoricalLookupResult | null>(null);
  const [leftScanId, setLeftScanId] = useState<string>('');
  const [rightScanId, setRightScanId] = useState<string>('');

  // Monitoring State
  const [watchTarget, setWatchTarget] = useState('');
  const [watchType, setWatchType] = useState<TargetType>('domain');
  const [watchInterval, setWatchInterval] = useState<number>(defaultMonitorIntervalMinutes);
  const [creatingWatch, setCreatingWatch] = useState(false);
  const [checkingWatchId, setCheckingWatchId] = useState<string | null>(null);
  const [monitorError, setMonitorError] = useState<string | null>(null);
  const [alertsByWatch, setAlertsByWatch] = useState<Record<string, MonitoringAlert[]>>({});

  const selectedCase = useMemo(
    () => cases.find((c) => c.id === selectedCaseId) || cases[0] || null,
    [cases, selectedCaseId]
  );

  useEffect(() => {
    if (selectedCase) {
      setEditStatus(selectedCase.status);
      setEditPriority(selectedCase.priority);
      setEditObjective(selectedCase.objective);
    }
  }, [selectedCase?.id]);

  useEffect(() => {
    let cancelled = false;
    async function loadLogs() {
      if (!user || !selectedCase) {
        setAuditLogs([]);
        return;
      }
      setLoadingAudit(true);
      try {
        const logs = await listCaseAuditLogs(user.uid, selectedCase.id);
        if (!cancelled) setAuditLogs(logs);
      } catch {
        if (!cancelled) setAuditLogs([]);
      } finally {
        if (!cancelled) setLoadingAudit(false);
      }
    }
    loadLogs();
    return () => {
      cancelled = true;
    };
  }, [user?.uid, selectedCase?.id]);

  useEffect(() => {
    let cancelled = false;
    async function loadAllWatchAlerts() {
      if (!user || monitors.length === 0) {
        setAlertsByWatch({});
        return;
      }
      const next: Record<string, MonitoringAlert[]> = {};
      await Promise.all(
        monitors.slice(0, 15).map(async (w) => {
          try {
            next[w.id] = await listWatchAlerts(user.uid, w.id);
          } catch {
            next[w.id] = [];
          }
        })
      );
      if (!cancelled) setAlertsByWatch(next);
    }
    loadAllWatchAlerts();
    return () => {
      cancelled = true;
    };
  }, [user?.uid, monitors]);

  const allAlerts = useMemo(() => {
    return Object.values(alertsByWatch)
      .flat()
      .sort((a, b) => new Date(b.detectedAt).getTime() - new Date(a.detectedAt).getTime());
  }, [alertsByWatch]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !newTitle.trim()) return;
    setCreatingCase(true);
    try {
      const targetSummaries = Array.from(
        new Set(investigations.map((i) => `${i.targetType}:${i.normalizedTarget}`))
      ).slice(0, 30);
      const maxRisk =
        investigations.length > 0 ? Math.max(...investigations.map((i) => i.riskScore)) : 0;
      const avgConf =
        investigations.length > 0
          ? Math.round(
              investigations.reduce((s, i) => s + i.confidenceScore, 0) / investigations.length
            )
          : 0;

      const created = await createCaseRecord(user, {
        title: newTitle.trim(),
        objective:
          newObjective.trim() || 'Unified multi-source OSINT case investigation and evidence tracking.',
        priority: newPriority,
        tags: newTags
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean),
        targetSummaries,
        investigationIds: investigations.map((i) => i.id).slice(0, 30),
        correlationIds: graphs.map((g) => g.id).slice(0, 15),
        evidenceCount: evidence.length,
        riskScore: maxRisk,
        confidenceScore: avgConf,
      });

      setNewTitle('');
      setNewObjective('');
      setNewTags('');
      setSelectedCaseId(created.id);
      await onRefreshCasesAndMonitors();
    } finally {
      setCreatingCase(false);
    }
  };

  const handleUpdateCase = async () => {
    if (!user || !selectedCase) return;
    setSavingCase(true);
    try {
      await updateCaseRecord(
        user,
        selectedCase.id,
        {
          status: editStatus,
          priority: editPriority,
          objective: editObjective,
        },
        `Updated status to ${editStatus}, priority ${editPriority}.`
      );
      await onRefreshCasesAndMonitors();
      const logs = await listCaseAuditLogs(user.uid, selectedCase.id);
      setAuditLogs(logs);
    } finally {
      setSavingCase(false);
    }
  };

  const handleExportCasePdf = async () => {
    if (!selectedCase) return;
    setExportingPdf(true);
    try {
      const blob = await fetchCasePdfBlob({
        caseId: selectedCase.id,
        caseTitle: selectedCase.title,
        objective: selectedCase.objective,
        status: selectedCase.status,
        priority: selectedCase.priority,
        executiveSummary: `Case contains ${investigations.length} workspace investigation(s) and ${evidence.length} normalized evidence item(s).`,
        investigations,
        graphs,
      });
      triggerFileDownload(blob, `osintx-case-${selectedCase.id}.pdf`, 'application/pdf');
      if (user) {
        await appendCaseAuditLog(user, selectedCase.id, 'EXPORT_PDF', 'Exported branded Case PDF report.');
        const logs = await listCaseAuditLogs(user.uid, selectedCase.id);
        setAuditLogs(logs);
      }
    } finally {
      setExportingPdf(false);
    }
  };

  const handleExportCaseJson = () => {
    if (!selectedCase) return;
    const payload = {
      exportedAt: new Date().toISOString(),
      case: selectedCase,
      investigations,
      evidence,
      auditLogs,
    };
    triggerFileDownload(
      JSON.stringify(payload, null, 2),
      `osintx-case-${selectedCase.id}.json`,
      'application/json'
    );
  };

  const handleHistoricalLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!histTarget.trim()) return;
    setHistLoading(true);
    setHistError(null);
    try {
      const res = await fetchHistoricalIntelligence({
        target: histTarget.trim(),
        targetType: histType,
      });
      setHistResult(res);
    } catch (err) {
      setHistError(err instanceof Error ? err.message : 'Historical lookup failed.');
    } finally {
      setHistLoading(false);
    }
  };

  const handleCreateWatch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !watchTarget.trim()) return;
    setCreatingWatch(true);
    setMonitorError(null);
    try {
      await createMonitorWatch(user, {
        target: watchTarget.trim(),
        targetType: watchType,
        intervalMinutes: watchInterval,
        caseId: selectedCase?.id || null,
      });
      setWatchTarget('');
      await onRefreshCasesAndMonitors();
    } catch (err) {
      setMonitorError(err instanceof Error ? err.message : 'Failed to create monitoring watch.');
    } finally {
      setCreatingWatch(false);
    }
  };

  const handleRunWatchCheck = async (watch: MonitoringWatch) => {
    if (!user) {
      onSignIn();
      return;
    }
    setCheckingWatchId(watch.id);
    setMonitorError(null);
    try {
      const outcome = await runProtectedMonitorCheck({
        target: watch.target,
        targetType: watch.targetType,
        previousHash: watch.lastContentHash,
        previousSnapshotJson: watch.lastSnapshotJson,
      });

      await updateMonitorWatch(watch.id, {
        lastCheckedAt: outcome.checkedAt,
        lastContentHash: outcome.currentHash,
        lastSummary: outcome.currentSummary,
        lastSnapshotJson: outcome.currentSnapshotJson,
      });

      if (outcome.changed) {
        await createMonitorAlert(user, watch.id, {
          target: outcome.target,
          targetType: outcome.targetType,
          severity: outcome.severity,
          title: `State change on ${outcome.target}`,
          diffSummary: outcome.diffSummary,
          previousHash: watch.lastContentHash,
          currentHash: outcome.currentHash,
          changes: outcome.changes,
        });
      }

      await onRefreshCasesAndMonitors();
      const refreshed = await listWatchAlerts(user.uid, watch.id);
      setAlertsByWatch((prev) => ({ ...prev, [watch.id]: refreshed }));
    } catch (err) {
      setMonitorError(err instanceof Error ? err.message : 'Live monitor check failed.');
    } finally {
      setCheckingWatchId(null);
    }
  };

  const scanComparison = useMemo(() => {
    const left = investigations.find((i) => i.id === leftScanId);
    const right = investigations.find((i) => i.id === rightScanId);
    if (!left || !right) return null;
    const rows: Array<{ field: string; before: string; after: string; changed: boolean }> = [
      {
        field: 'Target',
        before: `${left.targetType}:${left.normalizedTarget}`,
        after: `${right.targetType}:${right.normalizedTarget}`,
        changed: left.normalizedTarget !== right.normalizedTarget,
      },
      {
        field: 'Risk Score & Level',
        before: `${left.riskLevel.toUpperCase()} (${left.riskScore}/100)`,
        after: `${right.riskLevel.toUpperCase()} (${right.riskScore}/100)`,
        changed: left.riskScore !== right.riskScore || left.riskLevel !== right.riskLevel,
      },
      {
        field: 'Confidence Score',
        before: `${left.confidenceScore}%`,
        after: `${right.confidenceScore}%`,
        changed: left.confidenceScore !== right.confidenceScore,
      },
      {
        field: 'Indicators Count',
        before: String(left.indicators.length),
        after: String(right.indicators.length),
        changed: left.indicators.length !== right.indicators.length,
      },
      {
        field: 'Live Sources Count',
        before: String(left.sources.filter((s) => s.status === 'live').length),
        after: String(right.sources.filter((s) => s.status === 'live').length),
        changed:
          left.sources.filter((s) => s.status === 'live').length !==
          right.sources.filter((s) => s.status === 'live').length,
      },
    ];
    return { left, right, rows };
  }, [investigations, leftScanId, rightScanId]);

  return (
    <div className="space-y-6">
      {/* Header & Tabs */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">
              Case Management, Historical Diffs &amp; Monitoring Alerts
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Organize investigations into persistent Firestore cases with immutable audit logs, query Wayback &amp;
              CT archives, and track live infrastructure or profile changes.
            </p>
          </div>
          {!user && (
            <button
              type="button"
              onClick={onSignIn}
              className="self-start md:self-auto inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors"
            >
              <Lock className="w-3.5 h-3.5" />
              Sign In to Manage Cases &amp; Monitors
            </button>
          )}
        </div>

        <div className="flex flex-wrap gap-2 pt-2 border-t border-[#1E2945]">
          <button
            type="button"
            onClick={() => setActiveTab('cases')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'cases'
                ? 'bg-blue-600/20 border-blue-500/40 text-blue-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            <Briefcase className="w-3.5 h-3.5" />
            Cases &amp; Audit Trail ({cases.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('historical')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'historical'
                ? 'bg-purple-600/20 border-purple-500/40 text-purple-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            Historical Archives &amp; Diffs
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('monitoring')}
            className={`inline-flex items-center gap-2 px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'monitoring'
                ? 'bg-amber-600/20 border-amber-500/40 text-amber-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            <Bell className="w-3.5 h-3.5" />
            Monitoring &amp; Alerts ({monitors.length} watches / {allAlerts.filter((a) => !a.acknowledged).length} unread)
          </button>
        </div>
      </section>

      {/* TAB 1: CASES */}
      {activeTab === 'cases' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left: Create Case + Case List */}
          <div className="xl:col-span-5 space-y-5">
            {user && (
              <form
                onSubmit={handleCreateCase}
                className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100 border-b border-[#1E2945] pb-2.5">
                  <FolderPlus className="w-4 h-4 text-blue-400" />
                  <span>Create Investigation Case</span>
                </div>
                <input
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Case title (e.g. Suspected Lookalike Infrastructure)..."
                  className="w-full h-9 px-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
                />
                <textarea
                  rows={2}
                  value={newObjective}
                  onChange={(e) => setNewObjective(e.target.value)}
                  placeholder="Analytical objective or scope..."
                  className="w-full p-2.5 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
                />
                <div className="grid grid-cols-2 gap-2.5">
                  <select
                    aria-label="New case priority"
                    value={newPriority}
                    onChange={(e) =>
                      setNewPriority(e.target.value as InvestigationCaseRecord['priority'])
                    }
                    className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
                  >
                    <option value="low">Low Priority</option>
                    <option value="medium">Medium Priority</option>
                    <option value="high">High Priority</option>
                    <option value="critical">Critical Priority</option>
                  </select>
                  <input
                    type="text"
                    value={newTags}
                    onChange={(e) => setNewTags(e.target.value)}
                    placeholder="Tags (comma-separated)"
                    className="h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-100"
                  />
                </div>
                <button
                  type="submit"
                  disabled={!newTitle.trim() || creatingCase}
                  className="w-full h-9 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-medium rounded-lg transition-colors"
                >
                  {creatingCase
                    ? 'Creating Case...'
                    : `Create Case (Attach ${investigations.length} workspace scan(s))`}
                </button>
              </form>
            )}

            <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
              <div className="px-4 py-3 border-b border-[#1E2945] text-xs font-medium text-slate-400">
                Saved Cases ({cases.length})
              </div>
              {cases.length === 0 ? (
                <div className="p-8 text-center text-xs text-slate-400">
                  {user
                    ? 'No cases created yet. Create a case above to link investigations and generate consolidated Case PDFs.'
                    : 'Sign in with Google to create and persist investigation cases.'}
                </div>
              ) : (
                <div className="divide-y divide-[#1E2945] max-h-[460px] overflow-y-auto">
                  {cases.map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      onClick={() => setSelectedCaseId(c.id)}
                      className={`w-full text-left p-4 space-y-1.5 transition-colors ${
                        selectedCase?.id === c.id ? 'bg-[#131C33]' : 'hover:bg-[#131C33]/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                        <span className="text-blue-400 uppercase">{c.status.replace('_', ' ')}</span>
                        <span className="text-amber-300 uppercase">{c.priority}</span>
                      </div>
                      <div className="text-sm font-medium text-slate-100 truncate">{c.title}</div>
                      <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                        {c.targetSummaries.length} target(s) · Risk {c.riskScore}/100 · Updated{' '}
                        {new Date(c.updatedAt).toLocaleDateString()}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </div>

          {/* Right: Case Editor & Append-Only Audit Log */}
          <div className="xl:col-span-7 space-y-5">
            {selectedCase ? (
              <>
                <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1E2945] pb-3">
                    <div>
                      <div className="font-mono text-xs text-blue-400">{selectedCase.id}</div>
                      <h2 className="text-lg font-semibold text-slate-100">{selectedCase.title}</h2>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        onClick={handleExportCasePdf}
                        disabled={exportingPdf}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors"
                      >
                        <Download className="w-3.5 h-3.5" />
                        {exportingPdf ? 'Building PDF...' : 'Case PDF'}
                      </button>
                      <button
                        type="button"
                        onClick={handleExportCaseJson}
                        className="px-3 py-1.5 text-xs font-medium rounded-lg border border-[#243254] hover:border-slate-500 text-slate-200"
                      >
                        JSON
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await deleteCaseRecord(selectedCase.id);
                          setSelectedCaseId(null);
                          await onRefreshCasesAndMonitors();
                        }}
                        title="Delete case"
                        className="p-1.5 rounded-lg border border-[#243254] hover:border-red-500/50 text-slate-400 hover:text-red-400"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div className="space-y-1">
                      <label htmlFor="case-status-select" className="block text-slate-400">
                        Status
                      </label>
                      <select
                        id="case-status-select"
                        value={editStatus}
                        onChange={(e) => setEditStatus(e.target.value as CaseStatus)}
                        className="w-full h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-slate-100"
                      >
                        <option value="open">Open</option>
                        <option value="in_review">In Review</option>
                        <option value="closed">Closed</option>
                        <option value="archived">Archived</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="case-priority-select" className="block text-slate-400">
                        Priority
                      </label>
                      <select
                        id="case-priority-select"
                        value={editPriority}
                        onChange={(e) =>
                          setEditPriority(e.target.value as InvestigationCaseRecord['priority'])
                        }
                        className="w-full h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-slate-100"
                      >
                        <option value="low">Low</option>
                        <option value="medium">Medium</option>
                        <option value="high">High</option>
                        <option value="critical">Critical</option>
                      </select>
                    </div>
                  </div>

                  <div className="space-y-1 text-xs">
                    <label htmlFor="case-objective-edit" className="block text-slate-400">
                      Objective
                    </label>
                    <textarea
                      id="case-objective-edit"
                      rows={2}
                      value={editObjective}
                      onChange={(e) => setEditObjective(e.target.value)}
                      className="w-full p-2.5 bg-[#060913] border border-[#243254] rounded-lg text-slate-100"
                    />
                  </div>

                  <button
                    type="button"
                    onClick={handleUpdateCase}
                    disabled={savingCase}
                    className="px-4 py-1.5 text-xs font-medium rounded-lg bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 text-slate-100"
                  >
                    {savingCase ? 'Saving...' : 'Save Case Changes'}
                  </button>

                  {selectedCase.targetSummaries.length > 0 && (
                    <div className="pt-3 border-t border-[#1E2945] space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        Attached Targets
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {selectedCase.targetSummaries.map((t) => (
                          <span
                            key={t}
                            className="px-2 py-0.5 bg-[#060913] border border-[#1E2945] rounded text-[11px] font-mono text-slate-300"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </section>

                {/* Append-Only Audit Log */}
                <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between border-b border-[#1E2945] pb-2.5">
                    <h3 className="text-sm font-semibold text-slate-100">Immutable Case Audit Log</h3>
                    <span className="font-mono text-xs text-slate-400 tabular-nums">
                      {auditLogs.length} entry(s)
                    </span>
                  </div>
                  {loadingAudit ? (
                    <div className="text-xs text-slate-400 flex items-center gap-2">
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      Loading audit trail...
                    </div>
                  ) : auditLogs.length === 0 ? (
                    <p className="text-xs text-slate-400">No audit entries recorded yet.</p>
                  ) : (
                    <div className="divide-y divide-[#1E2945] max-h-[240px] overflow-y-auto text-xs">
                      {auditLogs.map((log) => (
                        <div key={log.id} className="py-2.5 space-y-0.5">
                          <div className="flex items-center justify-between font-mono text-[11px]">
                            <span className="text-blue-400">{log.action}</span>
                            <span className="text-slate-500 tabular-nums">
                              {new Date(log.createdAt).toLocaleString()}
                            </span>
                          </div>
                          <div className="text-slate-200">{log.detail}</div>
                          <div className="text-[11px] text-slate-500">Actor: {log.actorEmail}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </>
            ) : (
              <section className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center text-xs text-slate-400">
                Select or create a case on the left to inspect its targets, export consolidated PDFs, or review audit
                history.
              </section>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: HISTORICAL DIFFS */}
      {activeTab === 'historical' && (
        <div className="space-y-6">
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
            <h2 className="text-sm font-semibold text-slate-100">
              Live Wayback Machine &amp; Certificate Transparency Archive Lookup
            </h2>
            <form onSubmit={handleHistoricalLookup} className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={histTarget}
                onChange={(e) => setHistTarget(e.target.value)}
                placeholder="Enter domain (e.g. cloudflare.com) or URL (https://example.com)..."
                className="flex-1 h-10 px-3.5 bg-[#060913] border border-[#243254] rounded-lg text-xs font-mono text-slate-100"
              />
              <select
                aria-label="Historical target type"
                value={histType}
                onChange={(e) => setHistType(e.target.value === 'url' ? 'url' : 'domain')}
                className="h-10 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
              >
                <option value="domain">Domain (Wayback + crt.sh)</option>
                <option value="url">URL (Wayback CDX)</option>
              </select>
              <button
                type="submit"
                disabled={!histTarget.trim() || histLoading}
                className="h-10 px-5 bg-purple-600 hover:bg-purple-500 disabled:opacity-40 text-white text-xs font-medium rounded-lg inline-flex items-center justify-center gap-2 whitespace-nowrap"
              >
                {histLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <History className="w-3.5 h-3.5" />}
                Query Archives
              </button>
            </form>

            {histError && (
              <div className="bg-red-950/30 border border-red-500/40 rounded-lg p-3 text-xs text-red-200">
                {histError}
              </div>
            )}

            {histResult && (
              <div className="space-y-4 pt-2 border-t border-[#1E2945] text-xs">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-4 space-y-1.5">
                    <div className="font-semibold text-blue-300">
                      Wayback CDX: {histResult.waybackStatus.toUpperCase()}
                    </div>
                    <p className="text-slate-300">{histResult.waybackNote}</p>
                  </div>
                  <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-4 space-y-1.5">
                    <div className="font-semibold text-purple-300">
                      Certificate Transparency: {histResult.ctStatus.toUpperCase()}
                    </div>
                    <p className="text-slate-300">{histResult.ctNote}</p>
                  </div>
                </div>

                {histResult.waybackSnapshots.length > 0 && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                        <tr>
                          <th className="py-2 px-3 font-medium">Archive Date</th>
                          <th className="py-2 px-3 font-medium">HTTP</th>
                          <th className="py-2 px-3 font-medium">MIME</th>
                          <th className="py-2 px-3 font-medium">Digest</th>
                          <th className="py-2 px-3 font-medium text-right">Archive Link</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2945]">
                        {histResult.waybackSnapshots.slice(0, 12).map((snap) => (
                          <tr key={`${snap.timestamp}-${snap.digest}`}>
                            <td className="py-2 px-3 font-mono tabular-nums text-slate-200">
                              {snap.isoDate.slice(0, 10)}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-300">{snap.statusCode}</td>
                            <td className="py-2 px-3 font-mono text-slate-400">{snap.mimeType}</td>
                            <td className="py-2 px-3 font-mono text-slate-500">{snap.digest.slice(0, 14)}</td>
                            <td className="py-2 px-3 text-right">
                              {isSafeHttpUrl(snap.archiveUrl) && (
                                <a
                                  href={snap.archiveUrl}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 underline"
                                >
                                  View
                                  <ExternalLink className="w-3 h-3" />
                                </a>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {histResult.limitations.length > 0 && (
                  <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 text-slate-400 space-y-1">
                    <div className="font-semibold text-slate-300">Historical Coverage Limitations</div>
                    <ul className="list-disc pl-4 space-y-0.5">
                      {histResult.limitations.map((l, i) => (
                        <li key={i}>{l}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Local Comparison of Two Recorded Scans */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
            <h2 className="text-sm font-semibold text-slate-100">Compare Recorded Scans Side-by-Side</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <select
                aria-label="Baseline scan"
                value={leftScanId}
                onChange={(e) => setLeftScanId(e.target.value)}
                className="h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-slate-200"
              >
                <option value="">Select baseline scan...</option>
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.targetType.toUpperCase()}: {inv.normalizedTarget} ({new Date(inv.executedAt).toLocaleString()})
                  </option>
                ))}
              </select>
              <select
                aria-label="Comparison scan"
                value={rightScanId}
                onChange={(e) => setRightScanId(e.target.value)}
                className="h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-slate-200"
              >
                <option value="">Select comparison scan...</option>
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.targetType.toUpperCase()}: {inv.normalizedTarget} ({new Date(inv.executedAt).toLocaleString()})
                  </option>
                ))}
              </select>
            </div>

            {scanComparison && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                    <tr>
                      <th className="py-2 px-3 font-medium">Attribute</th>
                      <th className="py-2 px-3 font-medium">Baseline</th>
                      <th className="py-2 px-3 font-medium">Comparison</th>
                      <th className="py-2 px-3 font-medium">Delta</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2945]">
                    {scanComparison.rows.map((r) => (
                      <tr key={r.field}>
                        <td className="py-2 px-3 font-medium text-slate-200">{r.field}</td>
                        <td className="py-2 px-3 font-mono text-slate-400">{r.before}</td>
                        <td className="py-2 px-3 font-mono text-slate-200">{r.after}</td>
                        <td className={`py-2 px-3 font-mono ${r.changed ? 'text-amber-400' : 'text-slate-500'}`}>
                          {r.changed ? 'CHANGED' : 'UNCHANGED'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 3: MONITORING & ALERTS */}
      {activeTab === 'monitoring' && (
        <div className="space-y-6">
          {!user ? (
            <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-8 text-center space-y-3">
              <Lock className="w-7 h-7 text-purple-400 mx-auto" />
              <div className="text-sm font-semibold text-slate-100">
                Authentication Required for Continuous Monitoring
              </div>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Monitoring watches and server-side live diff checks verify your Firebase ID token before storing
                baselines or firing diff alerts.
              </p>
              <button
                type="button"
                onClick={onSignIn}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white"
              >
                Sign In with Google
              </button>
            </section>
          ) : (
            <>
              <form
                onSubmit={handleCreateWatch}
                className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 flex flex-col md:flex-row gap-3"
              >
                <input
                  type="text"
                  value={watchTarget}
                  onChange={(e) => setWatchTarget(e.target.value)}
                  placeholder="Add watch target (domain, IP, URL, email, or username)..."
                  className="flex-1 h-10 px-3.5 bg-[#060913] border border-[#243254] rounded-lg text-xs font-mono text-slate-100"
                />
                <select
                  aria-label="Monitor target type"
                  value={watchType}
                  onChange={(e) => setWatchType(e.target.value as TargetType)}
                  className="h-10 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
                >
                  <option value="domain">Domain</option>
                  <option value="ip">IP</option>
                  <option value="url">URL</option>
                  <option value="email">Email</option>
                  <option value="username">Username</option>
                </select>
                <input
                  type="number"
                  aria-label="Check interval minutes"
                  min={5}
                  max={10080}
                  value={watchInterval}
                  onChange={(e) => setWatchInterval(Number(e.target.value) || 60)}
                  className="w-28 h-10 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs font-mono text-slate-100"
                  title="Interval in minutes"
                />
                <button
                  type="submit"
                  disabled={!watchTarget.trim() || creatingWatch}
                  className="h-10 px-4 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-medium rounded-lg whitespace-nowrap"
                >
                  {creatingWatch ? 'Adding...' : 'Add Watch'}
                </button>
              </form>

              {monitorError && (
                <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-3.5 text-xs text-red-200">
                  {monitorError}
                </div>
              )}

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
                <section className="xl:col-span-6 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between border-b border-[#1E2945] pb-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                      <Activity className="w-4 h-4 text-blue-400" />
                      <span>Active Watchlist ({monitors.length})</span>
                    </div>
                  </div>
                  {monitors.length === 0 ? (
                    <p className="text-xs text-slate-400 py-4">No monitoring watches configured yet.</p>
                  ) : (
                    <div className="space-y-3">
                      {monitors.map((w) => (
                        <div
                          key={w.id}
                          className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-2 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="font-mono font-semibold text-slate-100 truncate">
                              <span className="text-blue-400 mr-2">{w.targetType.toUpperCase()}</span>
                              {w.target}
                            </div>
                            <span className="font-mono text-[11px] text-slate-400">
                              {w.status.toUpperCase()} · {w.intervalMinutes}m
                            </span>
                          </div>
                          {w.lastSummary && <div className="text-slate-300">{w.lastSummary}</div>}
                          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono text-slate-500">
                            <span className="tabular-nums">
                              {w.lastCheckedAt
                                ? `Checked ${new Date(w.lastCheckedAt).toLocaleString()}`
                                : 'Never checked'}
                            </span>
                            <div className="flex items-center gap-2">
                              <button
                                type="button"
                                disabled={checkingWatchId === w.id}
                                onClick={() => handleRunWatchCheck(w)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-600/20 border border-blue-500/40 text-blue-200 hover:bg-blue-600/30"
                              >
                                <RefreshCw
                                  className={`w-3 h-3 ${checkingWatchId === w.id ? 'animate-spin' : ''}`}
                                />
                                Run Check
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  await updateMonitorWatch(w.id, {
                                    status: w.status === 'active' ? 'paused' : 'active',
                                  });
                                  await onRefreshCasesAndMonitors();
                                }}
                                title={w.status === 'active' ? 'Pause watch' : 'Resume watch'}
                                className="p-1 text-slate-400 hover:text-slate-200"
                              >
                                {w.status === 'active' ? (
                                  <Pause className="w-3.5 h-3.5" />
                                ) : (
                                  <Play className="w-3.5 h-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={async () => {
                                  await deleteMonitorWatch(w.id);
                                  await onRefreshCasesAndMonitors();
                                }}
                                title="Delete watch"
                                className="p-1 text-slate-500 hover:text-red-400"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                <section className="xl:col-span-6 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3">
                  <div className="flex items-center justify-between border-b border-[#1E2945] pb-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                      <Bell className="w-4 h-4 text-amber-400" />
                      <span>Detected State Diff Alerts ({allAlerts.length})</span>
                    </div>
                  </div>
                  {allAlerts.length === 0 ? (
                    <p className="text-xs text-slate-400 py-4">
                      No state changes detected yet. Run a baseline check on any watch, then re-check later to detect
                      DNS, TLS, page hash, or profile diffs.
                    </p>
                  ) : (
                    <div className="space-y-3 max-h-[480px] overflow-y-auto">
                      {allAlerts.map((alert) => (
                        <div
                          key={alert.id}
                          className={`bg-[#060913] border rounded-lg p-3.5 space-y-2 text-xs ${
                            alert.acknowledged ? 'border-[#1E2945] opacity-75' : 'border-amber-500/40'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-slate-100">{alert.title}</span>
                            <span
                              className={`font-mono text-[11px] uppercase ${
                                alert.severity === 'critical'
                                  ? 'text-red-400'
                                  : alert.severity === 'warning'
                                  ? 'text-amber-400'
                                  : 'text-blue-400'
                              }`}
                            >
                              {alert.severity}
                            </span>
                          </div>
                          <p className="text-slate-300">{alert.diffSummary}</p>
                          {alert.changes.length > 0 && (
                            <div className="space-y-1 font-mono text-[11px] text-slate-400 bg-[#0E1528] rounded p-2">
                              {alert.changes.slice(0, 6).map((ch, idx) => (
                                <div key={`${ch.field}-${idx}`}>
                                  {ch.field}: {ch.previousValue} → {ch.currentValue}
                                </div>
                              ))}
                            </div>
                          )}
                          <div className="flex items-center justify-between text-[11px] text-slate-500 pt-1">
                            <span className="font-mono tabular-nums">
                              {new Date(alert.detectedAt).toLocaleString()}
                            </span>
                            {!alert.acknowledged && (
                              <button
                                type="button"
                                onClick={async () => {
                                  await acknowledgeMonitorAlert(alert.watchId, alert.id);
                                  const refreshed = await listWatchAlerts(user.uid, alert.watchId);
                                  setAlertsByWatch((prev) => ({ ...prev, [alert.watchId]: refreshed }));
                                }}
                                className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300 font-medium"
                              >
                                <Check className="w-3 h-3" />
                                Acknowledge
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
