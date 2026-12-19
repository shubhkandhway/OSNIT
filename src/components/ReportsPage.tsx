import React, { useEffect, useState } from 'react';
import {
  Download,
  FileText,
  Loader2,
  MessageSquarePlus,
  Search,
  Trash2,
} from 'lucide-react';
import type { User } from 'firebase/auth';
import {
  addInvestigationNote,
  deleteInvestigationNote,
  deleteInvestigationRecord,
  listInvestigationNotes,
  updateInvestigationAssessment,
} from '../lib/investigationsRepo';
import {
  fetchCasePdfBlob,
  triggerFileDownload,
} from '../lib/osintApi';
import type {
  CorrelationGraphResult,
  DataMode,
  EvidenceItem,
  InvestigationNoteRecord,
  InvestigationResult,
  RiskLevel,
  SavedInvestigationRecord,
  TargetType,
} from '../types/osint';
import { RiskScoreGauge } from './Charts';

interface ReportsPageProps {
  user: User | null;
  savedRecords: SavedInvestigationRecord[];
  sessionResults: InvestigationResult[];
  workspaceInvestigations: InvestigationResult[];
  workspaceGraphs: CorrelationGraphResult[];
  evidence: EvidenceItem[];
  selectedRecordId: string | null;
  onSelectRecord: (id: string | null) => void;
  onRefreshSaved: () => Promise<void>;
  onSignIn: () => void;
}

import { exportInvestigationPdf } from '../lib/pdfExport';

export function ReportsPage({
  user,
  savedRecords,
  sessionResults,
  workspaceInvestigations,
  workspaceGraphs,
  evidence,
  selectedRecordId,
  onSelectRecord,
  onRefreshSaved,
  onSignIn,
}: ReportsPageProps) {
  const [exportingCasePdf, setExportingCasePdf] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | TargetType>('all');
  const [modeFilter, setModeFilter] = useState<'all' | DataMode>('all');

  const [notes, setNotes] = useState<InvestigationNoteRecord[]>([]);
  const [loadingNotes, setLoadingNotes] = useState(false);
  const [noteInput, setNoteInput] = useState('');
  const [noteClass, setNoteClass] = useState<InvestigationNoteRecord['classification']>('observation');
  const [submittingNote, setSubmittingNote] = useState(false);

  const [editingSummary, setEditingSummary] = useState('');
  const [editingRisk, setEditingRisk] = useState<RiskLevel>('low');
  const [savingUpdate, setSavingUpdate] = useState(false);

  const combinedRecords: SavedInvestigationRecord[] = [
    ...savedRecords,
    ...sessionResults
      .filter((s) => !savedRecords.some((r) => r.id === s.id))
      .map((s) => ({
        id: s.id,
        ownerId: 'session',
        target: s.target,
        targetType: s.targetType,
        dataMode: s.dataMode,
        riskLevel: s.riskLevel,
        riskScore: s.riskScore,
        confidenceScore: s.confidenceScore,
        summary: s.summary,
        indicatorLabels: s.indicators.map((i) => i.title),
        sourceNames: s.sources.map((src) => src.name),
        details: {
          normalizedTarget: s.normalizedTarget,
          indicators: s.indicators,
          sources: s.sources,
          timeline: s.timeline,
          disclaimer: s.disclaimer,
        },
        createdAt: s.executedAt,
        updatedAt: s.executedAt,
      })),
  ];

  const filtered = combinedRecords.filter((rec) => {
    if (typeFilter !== 'all' && rec.targetType !== typeFilter) return false;
    if (modeFilter !== 'all' && rec.dataMode !== modeFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        rec.target.toLowerCase().includes(q) ||
        rec.summary.toLowerCase().includes(q) ||
        rec.id.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const activeRecord =
    filtered.find((r) => r.id === selectedRecordId) ||
    combinedRecords.find((r) => r.id === selectedRecordId) ||
    filtered[0] ||
    null;

  const isFirestoreSaved = Boolean(activeRecord && savedRecords.some((r) => r.id === activeRecord.id));

  useEffect(() => {
    if (activeRecord) {
      setEditingSummary(activeRecord.summary);
      setEditingRisk(activeRecord.riskLevel);
    }
  }, [activeRecord?.id]);

  useEffect(() => {
    let cancelled = false;
    async function loadNotes() {
      if (!user || !activeRecord || !isFirestoreSaved) {
        setNotes([]);
        return;
      }
      setLoadingNotes(true);
      try {
        const list = await listInvestigationNotes(user.uid, activeRecord.id);
        if (!cancelled) setNotes(list);
      } finally {
        if (!cancelled) setLoadingNotes(false);
      }
    }
    loadNotes();
    return () => {
      cancelled = true;
    };
  }, [user?.uid, activeRecord?.id, isFirestoreSaved]);

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !activeRecord || !isFirestoreSaved || !noteInput.trim()) return;
    setSubmittingNote(true);
    try {
      const created = await addInvestigationNote(user.uid, activeRecord.id, noteInput, noteClass);
      setNotes((prev) => [created, ...prev]);
      setNoteInput('');
    } finally {
      setSubmittingNote(false);
    }
  };

  const handleDeleteNote = async (noteId: string) => {
    if (!activeRecord || !isFirestoreSaved) return;
    await deleteInvestigationNote(activeRecord.id, noteId);
    setNotes((prev) => prev.filter((n) => n.id !== noteId));
  };

  const handleSaveAssessment = async () => {
    if (!activeRecord || !isFirestoreSaved) return;
    setSavingUpdate(true);
    try {
      await updateInvestigationAssessment(activeRecord.id, {
        summary: editingSummary,
        riskLevel: editingRisk,
        riskScore: activeRecord.riskScore,
      });
      await onRefreshSaved();
    } finally {
      setSavingUpdate(false);
    }
  };

  const handleDeleteInvestigation = async (id: string) => {
    await deleteInvestigationRecord(id);
    if (selectedRecordId === id) {
      onSelectRecord(null);
    }
    await onRefreshSaved();
  };

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Investigation History & PDF Reports</h1>
          <p className="text-xs text-slate-400 mt-1">
            Review saved Firestore investigations, attach analyst case notes, and generate downloadable PDF intelligence reports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 self-start lg:self-auto">
          <button
            type="button"
            disabled={workspaceInvestigations.length === 0 || exportingCasePdf}
            onClick={async () => {
              setExportingCasePdf(true);
              try {
                const blob = await fetchCasePdfBlob({
                  caseId: `workspace_${Date.now()}`,
                  caseTitle: 'OSINTX Consolidated Intelligence Dossier',
                  objective: 'Unified multi-source public OSINT findings, evidence inventory, and timeline.',
                  status: 'open',
                  priority: 'medium',
                  investigations: workspaceInvestigations,
                  graphs: workspaceGraphs,
                });
                triggerFileDownload(blob, `osintx-workspace-dossier.pdf`, 'application/pdf');
              } finally {
                setExportingCasePdf(false);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-purple-600/25 border border-purple-500/40 hover:bg-purple-600/35 disabled:opacity-40 text-purple-100 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            {exportingCasePdf ? 'Generating Dossier...' : 'Consolidated Case PDF'}
          </button>

          <button
            type="button"
            disabled={evidence.length === 0}
            onClick={() => {
              const header = ['EV_ID', 'Type', 'Indicator', 'Source', 'Reliability', 'Status', 'Confidence', 'SHA256'];
              const rows = evidence.map((ev) => [
                ev.id,
                ev.indicatorType,
                ev.indicator,
                ev.source,
                ev.reliability,
                ev.verificationStatus,
                String(ev.confidenceScore),
                ev.contentHash,
              ]);
              const csv = [header, ...rows]
                .map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(','))
                .join('\n');
              triggerFileDownload(csv, 'osintx-evidence.csv', 'text/csv');
            }}
            className="px-3 py-2 text-xs font-medium rounded-lg border border-[#243254] hover:border-slate-500 disabled:opacity-40 text-slate-200 whitespace-nowrap"
          >
            Evidence CSV
          </button>

          {!user && (
            <button
              type="button"
              onClick={onSignIn}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap"
            >
              Sign In to Sync
            </button>
          )}
        </div>
      </section>

      {/* Filter Bar */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-4 flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by target, summary, or ID..."
            className="w-full h-9 pl-9 pr-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
          />
        </div>

        <select
          aria-label="Filter by module"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value as 'all' | TargetType)}
          className="h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
        >
          <option value="all">All Modules</option>
          <option value="domain">Domain</option>
          <option value="ip">IP Address</option>
          <option value="url">URL</option>
          <option value="email">Email</option>
          <option value="username">Username</option>
        </select>

        <select
          aria-label="Filter by data mode"
          value={modeFilter}
          onChange={(e) => setModeFilter(e.target.value as 'all' | DataMode)}
          className="h-9 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
        >
          <option value="all">All Data Modes</option>
          <option value="live">Live Only</option>
          <option value="partial">Partial Live</option>
          <option value="sample">Sample Demo</option>
        </select>
      </section>

      {filtered.length === 0 ? (
        <section className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center space-y-2">
          <FileText className="w-8 h-8 text-slate-500 mx-auto" />
          <div className="text-sm font-medium text-slate-200">No matching investigation reports</div>
          <p className="text-xs text-slate-400">
            Run an investigation in any OSINT module or adjust your search filters.
          </p>
        </section>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left Report List */}
          <div className="xl:col-span-5 bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden self-start">
            <div className="px-4 py-3 border-b border-[#1E2945] text-xs font-medium text-slate-400">
              {filtered.length} Report(s)
            </div>
            <div className="divide-y divide-[#1E2945] max-h-[680px] overflow-y-auto">
              {filtered.map((rec) => {
                const selected = activeRecord?.id === rec.id;
                return (
                  <button
                    key={rec.id}
                    type="button"
                    onClick={() => onSelectRecord(rec.id)}
                    className={`w-full text-left p-4 space-y-1.5 transition-colors ${
                      selected ? 'bg-[#131C33]' : 'hover:bg-[#131C33]/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-blue-400 uppercase">{rec.targetType}</span>
                      <span className="font-mono text-slate-400 tabular-nums">
                        {rec.riskLevel.toUpperCase()} · {rec.riskScore}/100
                      </span>
                    </div>
                    <div className="text-sm font-mono text-slate-100 truncate">{rec.target}</div>
                    <div className="flex items-center justify-between text-[11px] text-slate-400">
                      <span>{rec.dataMode.toUpperCase()} DATA</span>
                      <span className="font-mono tabular-nums">{new Date(rec.createdAt).toLocaleString()}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right Detailed Inspector & Notes */}
          {activeRecord && (
            <div className="xl:col-span-7 space-y-6">
              <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#1E2945] pb-4">
                  <div className="flex items-center gap-4 min-w-0">
                    <RiskScoreGauge score={activeRecord.riskScore} level={activeRecord.riskLevel} />
                    <div className="min-w-0 space-y-1">
                      <div className="text-xs font-mono text-slate-400">
                        {activeRecord.targetType.toUpperCase()} · {activeRecord.dataMode.toUpperCase()} ·{' '}
                        {activeRecord.confidenceScore}% confidence
                      </div>
                      <h2 className="text-lg font-mono font-semibold text-slate-100 break-all">
                        {activeRecord.target}
                      </h2>
                      <div className="text-xs text-slate-400 font-mono">
                        {isFirestoreSaved ? 'Persisted in Firestore' : 'Session-only (not yet saved to Firestore)'}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => exportInvestigationPdf(activeRecord, notes)}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 text-white transition-colors whitespace-nowrap"
                    >
                      <Download className="w-4 h-4" />
                      Download PDF
                    </button>
                    {isFirestoreSaved && (
                      <button
                        type="button"
                        onClick={() => handleDeleteInvestigation(activeRecord.id)}
                        title="Delete saved investigation"
                        className="p-2 rounded-lg border border-[#1E2945] hover:border-red-500/50 text-slate-400 hover:text-red-400 transition-colors"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>

                {/* Summary & Editable Assessment if Firestore Saved */}
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Intelligence Summary
                    </h3>
                    {isFirestoreSaved && (
                      <select
                        aria-label="Update risk classification"
                        value={editingRisk}
                        onChange={(e) => setEditingRisk(e.target.value as RiskLevel)}
                        className="h-7 px-2 bg-[#060913] border border-[#243254] rounded text-xs text-slate-200"
                      >
                        <option value="informational">Informational</option>
                        <option value="low">Low</option>
                        <option value="medium">Medium</option>
                        <option value="high">High</option>
                        <option value="critical">Critical</option>
                      </select>
                    )}
                  </div>

                  {isFirestoreSaved ? (
                    <div className="space-y-2">
                      <textarea
                        rows={3}
                        value={editingSummary}
                        onChange={(e) => setEditingSummary(e.target.value)}
                        className="w-full p-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-200 leading-relaxed"
                      />
                      <button
                        type="button"
                        onClick={handleSaveAssessment}
                        disabled={savingUpdate}
                        className="px-3 py-1.5 text-xs font-medium rounded-md bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 text-slate-200 transition-colors"
                      >
                        {savingUpdate ? 'Updating...' : 'Update Saved Assessment'}
                      </button>
                    </div>
                  ) : (
                    <p className="text-sm text-slate-300 leading-relaxed">{activeRecord.summary}</p>
                  )}
                </div>

                {/* Indicators */}
                <div className="space-y-2 pt-2 border-t border-[#1E2945]">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    Indicators ({activeRecord.details.indicators?.length ?? activeRecord.indicatorLabels.length})
                  </h3>
                  {(activeRecord.details.indicators?.length ?? 0) > 0 ? (
                    <ul className="space-y-2 text-xs">
                      {activeRecord.details.indicators!.map((ind) => (
                        <li key={ind.id} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 space-y-1">
                          <div className="flex justify-between font-medium text-slate-200">
                            <span>{ind.title}</span>
                            <span className="font-mono text-slate-400">{ind.severity.toUpperCase()}</span>
                          </div>
                          <div className="text-slate-400">{ind.evidence}</div>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-400">No suspicious indicators triggered.</p>
                  )}
                </div>

                {/* Sources */}
                <div className="space-y-2 pt-2 border-t border-[#1E2945]">
                  <h3 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                    Consulted Sources
                  </h3>
                  <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs font-mono text-slate-300">
                    {(activeRecord.details.sources || []).map((s, idx) => (
                      <span key={`${s.name}-${idx}`}>
                        {s.name} ({s.status})
                      </span>
                    ))}
                  </div>
                </div>
              </section>

              {/* Analyst Case Notes (Firestore Subcollection) */}
              <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
                <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
                  <h3 className="text-sm font-semibold text-slate-100">Analyst Case Notes</h3>
                  <span className="text-xs font-mono text-slate-400">{notes.length} note(s)</span>
                </div>

                {!user || !isFirestoreSaved ? (
                  <p className="text-xs text-slate-400">
                    Sign in with Google and save an investigation to attach persistent case notes.
                  </p>
                ) : (
                  <>
                    <form onSubmit={handleAddNote} className="space-y-3">
                      <textarea
                        rows={2}
                        value={noteInput}
                        onChange={(e) => setNoteInput(e.target.value)}
                        placeholder="Add verification note, escalation context, or false-positive reasoning..."
                        className="w-full p-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <select
                          aria-label="Note classification"
                          value={noteClass}
                          onChange={(e) =>
                            setNoteClass(e.target.value as InvestigationNoteRecord['classification'])
                          }
                          className="h-8 px-2.5 bg-[#060913] border border-[#243254] rounded-md text-xs text-slate-200"
                        >
                          <option value="observation">Observation</option>
                          <option value="verification">Verification</option>
                          <option value="escalation">Escalation</option>
                          <option value="false_positive">False Positive</option>
                        </select>
                        <button
                          type="submit"
                          disabled={submittingNote || !noteInput.trim()}
                          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white transition-colors"
                        >
                          <MessageSquarePlus className="w-3.5 h-3.5" />
                          {submittingNote ? 'Saving...' : 'Add Note'}
                        </button>
                      </div>
                    </form>

                    {loadingNotes ? (
                      <div className="flex items-center gap-2 text-xs text-slate-400 py-2">
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        Loading notes...
                      </div>
                    ) : notes.length === 0 ? (
                      <p className="text-xs text-slate-400">No analyst notes attached to this report yet.</p>
                    ) : (
                      <div className="divide-y divide-[#1E2945]">
                        {notes.map((n) => (
                          <div key={n.id} className="py-3 first:pt-0 last:pb-0 flex items-start justify-between gap-3">
                            <div className="space-y-1">
                              <div className="text-[11px] font-mono text-purple-300">
                                {n.classification.toUpperCase()} · {new Date(n.createdAt).toLocaleString()}
                              </div>
                              <p className="text-xs text-slate-200 leading-relaxed">{n.content}</p>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleDeleteNote(n.id)}
                              title="Delete note"
                              className="text-slate-500 hover:text-red-400 transition-colors shrink-0"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </section>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
