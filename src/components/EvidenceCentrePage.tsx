import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Columns2,
  Database,
  ExternalLink,
  Filter,
  GitMerge,
  RefreshCw,
  Search,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import type {
  EntityResolutionCandidate,
  EntityResolutionStatus,
  EvidenceItem,
  EvidenceVerificationStatus,
  QualityAssessment,
} from '../types/osint';

interface EvidenceCentrePageProps {
  evidence: EvidenceItem[];
  resolutionCandidates: EntityResolutionCandidate[];
  qualityAssessment: QualityAssessment;
  isSynthesizing: boolean;
  isAuthenticated: boolean;
  onRefreshWorkspace: () => void;
  onSaveEvidenceDecision: (
    evidenceId: string,
    status: EvidenceVerificationStatus,
    note: string
  ) => Promise<void>;
  onSaveResolutionDecision: (
    candidateId: string,
    status: EntityResolutionStatus,
    note: string
  ) => Promise<void>;
  onSignInRequest: () => void;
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

export function EvidenceCentrePage({
  evidence,
  resolutionCandidates,
  qualityAssessment,
  isSynthesizing,
  isAuthenticated,
  onRefreshWorkspace,
  onSaveEvidenceDecision,
  onSaveResolutionDecision,
  onSignInRequest,
}: EvidenceCentrePageProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [reliabilityFilter, setReliabilityFilter] = useState<string>('all');

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [inspectItemId, setInspectItemId] = useState<string | null>(null);
  const [decisionNote, setDecisionNote] = useState('');
  const [savingId, setSavingId] = useState<string | null>(null);

  const [resolutionNotes, setResolutionNotes] = useState<Record<string, string>>({});
  const [savingResolutionId, setSavingResolutionId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'evidence' | 'resolutions' | 'quality'>('evidence');

  const filteredEvidence = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return evidence.filter((item) => {
      if (typeFilter !== 'all' && item.indicatorType !== typeFilter) return false;
      if (statusFilter !== 'all' && item.verificationStatus !== statusFilter) return false;
      if (reliabilityFilter !== 'all' && item.reliability !== reliabilityFilter) return false;
      if (q) {
        return (
          item.id.toLowerCase().includes(q) ||
          item.indicator.toLowerCase().includes(q) ||
          item.source.toLowerCase().includes(q) ||
          item.summary.toLowerCase().includes(q) ||
          item.rawExcerpt.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [evidence, searchQuery, typeFilter, statusFilter, reliabilityFilter]);

  const inspectItem = useMemo(
    () => evidence.find((e) => e.id === inspectItemId) || filteredEvidence[0] || null,
    [evidence, inspectItemId, filteredEvidence]
  );

  const comparePair = useMemo(
    () => selectedIds.map((id) => evidence.find((e) => e.id === id)).filter(Boolean) as EvidenceItem[],
    [selectedIds, evidence]
  );

  const toggleCompare = (id: string) => {
    setSelectedIds((prev) => {
      if (prev.includes(id)) return prev.filter((p) => p !== id);
      if (prev.length >= 2) return [prev[1], id];
      return [...prev, id];
    });
  };

  const handleEvidenceDecision = async (
    item: EvidenceItem,
    nextStatus: EvidenceVerificationStatus
  ) => {
    if (!isAuthenticated) {
      onSignInRequest();
      return;
    }
    setSavingId(item.id);
    try {
      await onSaveEvidenceDecision(item.id, nextStatus, decisionNote || item.analystNote || '');
      setDecisionNote('');
    } finally {
      setSavingId(null);
    }
  };

  const handleResolutionDecision = async (
    cand: EntityResolutionCandidate,
    nextStatus: EntityResolutionStatus
  ) => {
    if (!isAuthenticated) {
      onSignInRequest();
      return;
    }
    setSavingResolutionId(cand.id);
    try {
      const note = resolutionNotes[cand.id] ?? cand.analystNote ?? '';
      await onSaveResolutionDecision(cand.id, nextStatus, note);
    } finally {
      setSavingResolutionId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Quality KPI Strip */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">
              Evidence Centre, Entity Resolution &amp; Quality Audit
            </h1>
            <p className="text-xs text-slate-400 mt-1">
              Normalized, SHA-256-hashed intelligence records extracted strictly from live and saved OSINT modules.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshWorkspace}
            disabled={isSynthesizing}
            className="self-start md:self-auto inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 text-slate-100 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSynthesizing ? 'animate-spin text-blue-400' : ''}`} />
            Re-synthesize Workspace
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 pt-2">
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Evidence Records</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-slate-100 mt-0.5">
              {evidence.length}
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Quality Health Score</div>
            <div
              className={`text-lg font-mono font-semibold tabular-nums mt-0.5 ${
                qualityAssessment.overallHealthScore >= 80
                  ? 'text-emerald-400'
                  : qualityAssessment.overallHealthScore >= 55
                  ? 'text-amber-400'
                  : 'text-red-400'
              }`}
            >
              {qualityAssessment.overallHealthScore}/100
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Resolution Candidates</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-purple-300 mt-0.5">
              {resolutionCandidates.length}
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Conflicts &amp; Duplicates</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-amber-300 mt-0.5">
              {qualityAssessment.conflictCount} / {qualityAssessment.duplicateCount}
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">Missing / Unverified</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-slate-300 mt-0.5">
              {qualityAssessment.missingSourceCount} / {qualityAssessment.unverifiedCount}
            </div>
          </div>
        </div>

        {/* Sub-view switcher */}
        <div className="flex flex-wrap gap-2 pt-2 border-t border-[#1E2945]">
          <button
            type="button"
            onClick={() => setActiveTab('evidence')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'evidence'
                ? 'bg-blue-600/20 border-blue-500/40 text-blue-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            Evidence Registry ({evidence.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('resolutions')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'resolutions'
                ? 'bg-purple-600/20 border-purple-500/40 text-purple-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            Entity Resolution Review ({resolutionCandidates.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('quality')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded-lg border transition-colors ${
              activeTab === 'quality'
                ? 'bg-amber-600/20 border-amber-500/40 text-amber-200'
                : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
            }`}
          >
            Data Quality Warnings ({qualityAssessment.warnings.length})
          </button>
        </div>
      </section>

      {/* TAB 1: Evidence Registry + Side-by-Side Comparison + Analyst Decision */}
      {activeTab === 'evidence' && (
        <div className="space-y-6">
          {/* Filter Bar */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-4 flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search EV-ID, indicator, source, summary, or excerpt..."
                className="w-full h-9 pl-9 pr-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Filter className="w-3.5 h-3.5 text-slate-400 hidden sm:block" />
              <select
                aria-label="Filter evidence by indicator type"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value)}
                className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
              >
                <option value="all">All Types</option>
                <option value="domain">Domain</option>
                <option value="ip">IP</option>
                <option value="url">URL</option>
                <option value="email">Email</option>
                <option value="username">Username</option>
                <option value="certificate">Certificate</option>
                <option value="dns">DNS</option>
                <option value="profile">Profile</option>
                <option value="relationship">Relationship</option>
              </select>

              <select
                aria-label="Filter evidence by verification status"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
              >
                <option value="all">All Statuses</option>
                <option value="verified">Verified</option>
                <option value="corroborated">Corroborated</option>
                <option value="unverified">Unverified</option>
                <option value="rejected_false_positive">Rejected FP</option>
              </select>

              <select
                aria-label="Filter evidence by source reliability"
                value={reliabilityFilter}
                onChange={(e) => setReliabilityFilter(e.target.value)}
                className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
              >
                <option value="all">All Tiers</option>
                <option value="authoritative">Authoritative</option>
                <option value="official_api">Official API</option>
                <option value="community_feed">Community Feed</option>
                <option value="public_html">Public HTML</option>
                <option value="derived">Derived</option>
              </select>
            </div>
          </section>

          {/* Side-by-Side Comparison Panel when 2 items checked */}
          {comparePair.length === 2 && (
            <section className="bg-[#0E1528] border border-purple-500/40 rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
                <div className="flex items-center gap-2">
                  <Columns2 className="w-4 h-4 text-purple-400" />
                  <h2 className="text-sm font-semibold text-slate-100">
                    Side-by-Side Evidence Comparison
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedIds([])}
                  className="text-xs text-slate-400 hover:text-slate-200"
                >
                  Clear Selection
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                {comparePair.map((ev) => (
                  <div key={ev.id} className="bg-[#060913] border border-[#1E2945] rounded-lg p-4 space-y-2">
                    <div className="flex items-center justify-between font-mono">
                      <span className="text-blue-400 font-semibold">{ev.id}</span>
                      <span className="text-slate-400 tabular-nums">{ev.confidenceScore}% conf</span>
                    </div>
                    <div className="font-mono text-slate-100 break-all">{ev.indicator}</div>
                    <div className="text-slate-400">
                      Source: {ev.source} ({ev.reliability})
                    </div>
                    <p className="text-slate-300 leading-relaxed">{ev.summary}</p>
                    <div className="font-mono text-[11px] text-slate-500 break-all">
                      SHA-256: {ev.contentHash}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          {filteredEvidence.length === 0 ? (
            <section className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center space-y-2">
              <Database className="w-8 h-8 text-slate-500 mx-auto" />
              <div className="text-sm font-medium text-slate-200">No evidence records match current filters</div>
              <p className="text-xs text-slate-400">
                Execute a Domain, IP, URL, Email, Username, or Correlation investigation to populate normalized evidence.
              </p>
            </section>
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
              <div className="xl:col-span-7 bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
                <div className="px-4 py-3 border-b border-[#1E2945] flex items-center justify-between text-xs text-slate-400">
                  <span>{filteredEvidence.length} normalized item(s)</span>
                  <span>Select 2 rows via checkbox to compare side-by-side</span>
                </div>
                <div className="divide-y divide-[#1E2945] max-h-[640px] overflow-y-auto">
                  {filteredEvidence.map((item) => {
                    const active = inspectItem?.id === item.id;
                    const checked = selectedIds.includes(item.id);
                    return (
                      <div
                        key={item.id}
                        className={`p-3.5 flex items-start gap-3 transition-colors ${
                          active ? 'bg-[#131C33]' : 'hover:bg-[#131C33]/40'
                        }`}
                      >
                        <input
                          type="checkbox"
                          aria-label={`Select ${item.id} for side-by-side comparison`}
                          checked={checked}
                          onChange={() => toggleCompare(item.id)}
                          className="mt-1 accent-purple-500"
                        />
                        <button
                          type="button"
                          onClick={() => setInspectItemId(item.id)}
                          className="flex-1 text-left min-w-0 space-y-1"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span className="font-mono font-semibold text-blue-400">{item.id}</span>
                            <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
                              <span className="text-slate-400">{item.indicatorType.toUpperCase()}</span>
                              <span
                                className={
                                  item.verificationStatus === 'verified'
                                    ? 'text-emerald-400'
                                    : item.verificationStatus === 'corroborated'
                                    ? 'text-blue-400'
                                    : item.verificationStatus === 'rejected_false_positive'
                                    ? 'text-red-400 line-through'
                                    : 'text-amber-400'
                                }
                              >
                                {item.verificationStatus.toUpperCase()}
                              </span>
                              <span className="text-slate-300">{item.confidenceScore}%</span>
                            </div>
                          </div>
                          <div className="text-xs font-mono text-slate-100 truncate">{item.indicator}</div>
                          <div className="text-xs text-slate-400 line-clamp-1">{item.summary}</div>
                          <div className="text-[11px] font-mono text-slate-500">
                            {item.source} · {item.reliability}
                          </div>
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Detail Inspector & Analyst Override */}
              {inspectItem && (
                <section className="xl:col-span-5 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4 self-start">
                  <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
                    <div>
                      <div className="text-xs font-mono text-blue-400">{inspectItem.id}</div>
                      <h2 className="text-sm font-semibold text-slate-100 mt-0.5 break-all">
                        {inspectItem.indicator}
                      </h2>
                    </div>
                    <span className="text-xs font-mono tabular-nums text-slate-300">
                      {inspectItem.confidenceScore}% conf
                    </span>
                  </div>

                  <dl className="space-y-2 text-xs">
                    <div className="flex justify-between gap-3 py-1 border-b border-[#1E2945]/60">
                      <dt className="text-slate-400">Source &amp; Tier</dt>
                      <dd className="font-mono text-slate-200 text-right">
                        {inspectItem.source} ({inspectItem.reliability})
                      </dd>
                    </div>
                    <div className="flex justify-between gap-3 py-1 border-b border-[#1E2945]/60">
                      <dt className="text-slate-400">Verification Status</dt>
                      <dd className="font-mono text-slate-200 uppercase">{inspectItem.verificationStatus}</dd>
                    </div>
                    <div className="flex justify-between gap-3 py-1 border-b border-[#1E2945]/60">
                      <dt className="text-slate-400">Collected At</dt>
                      <dd className="font-mono tabular-nums text-slate-300">
                        {new Date(inspectItem.collectedAt).toLocaleString()}
                      </dd>
                    </div>
                    {inspectItem.observedEventAt && (
                      <div className="flex justify-between gap-3 py-1 border-b border-[#1E2945]/60">
                        <dt className="text-slate-400">Event Timestamp</dt>
                        <dd className="font-mono tabular-nums text-slate-300">
                          {new Date(inspectItem.observedEventAt).toLocaleString()}
                        </dd>
                      </div>
                    )}
                    <div className="py-1 border-b border-[#1E2945]/60 space-y-1">
                      <dt className="text-slate-400">Evidence Summary</dt>
                      <dd className="text-slate-200 leading-relaxed">{inspectItem.summary}</dd>
                    </div>
                    <div className="py-1 border-b border-[#1E2945]/60 space-y-1">
                      <dt className="text-slate-400">Raw Public Excerpt</dt>
                      <dd className="bg-[#060913] border border-[#1E2945] rounded p-2.5 font-mono text-[11px] text-slate-300 break-words">
                        {inspectItem.rawExcerpt}
                      </dd>
                    </div>
                    <div className="py-1 space-y-1">
                      <dt className="text-slate-400">Integrity SHA-256 Digest</dt>
                      <dd className="font-mono text-[11px] text-slate-500 break-all">
                        {inspectItem.contentHash}
                      </dd>
                    </div>
                  </dl>

                  {isSafeHttpUrl(inspectItem.sourceUrl) && (
                    <a
                      href={inspectItem.sourceUrl!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-xs text-blue-400 hover:text-blue-300 underline underline-offset-2"
                    >
                      Open Source Reference
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  )}

                  {inspectItem.analystNote && (
                    <div className="bg-[#060913] border border-blue-500/30 rounded-lg p-3 text-xs text-blue-200">
                      <span className="font-semibold">Analyst Note:</span> {inspectItem.analystNote}
                    </div>
                  )}

                  {/* Analyst Verification Controls */}
                  <div className="pt-3 border-t border-[#1E2945] space-y-2.5">
                    <div className="text-xs font-medium text-slate-200">Analyst Evidence Review</div>
                    <textarea
                      rows={2}
                      value={decisionNote}
                      onChange={(e) => setDecisionNote(e.target.value)}
                      placeholder="Optional analyst rationale for verification or false-positive rejection..."
                      className="w-full p-2.5 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
                    />
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={savingId === inspectItem.id}
                        onClick={() => handleEvidenceDecision(inspectItem, 'verified')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600/20 border border-emerald-500/40 hover:bg-emerald-600/30 text-emerald-200 transition-colors"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Verify Evidence
                      </button>
                      <button
                        type="button"
                        disabled={savingId === inspectItem.id}
                        onClick={() => handleEvidenceDecision(inspectItem, 'rejected_false_positive')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-red-600/20 border border-red-500/40 hover:bg-red-600/30 text-red-200 transition-colors"
                      >
                        <XCircle className="w-3.5 h-3.5" />
                        Reject False Positive
                      </button>
                    </div>
                    {!isAuthenticated && (
                      <p className="text-[11px] text-slate-500">
                        Google Sign-In is required to persist evidence verification decisions to Firestore.
                      </p>
                    )}
                  </div>
                </section>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Entity Resolution Candidate Review */}
      {activeTab === 'resolutions' && (
        <section className="space-y-4">
          <div className="bg-[#0E1528] border border-purple-500/30 rounded-xl p-4 text-xs text-slate-300 leading-relaxed">
            <span className="font-semibold text-purple-300">Entity Resolution Discipline:</span> Exact technical
            links (DNS A/PTR, TLS SANs, verified backlinks) may qualify as strong or confirmed. Handle collisions
            across platforms are strictly capped at <span className="font-mono text-amber-300">POSSIBLE / INSUFFICIENT</span>{' '}
            and are never auto-merged without corroborating backlinks or analyst review.
          </div>

          {resolutionCandidates.length === 0 ? (
            <div className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center space-y-2">
              <GitMerge className="w-8 h-8 text-slate-500 mx-auto" />
              <div className="text-sm font-medium text-slate-200">No entity resolution candidates yet</div>
              <p className="text-xs text-slate-400">
                Run multi-target investigations or a Correlation Graph analysis to surface candidate entity links.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {resolutionCandidates.map((cand) => (
                <div
                  key={cand.id}
                  className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-3"
                >
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 border-b border-[#1E2945] pb-3">
                    <div className="space-y-1">
                      <div className="text-xs font-mono text-slate-400">
                        {cand.id} · {cand.matchType.replace(/_/g, ' ').toUpperCase()}
                      </div>
                      <div className="text-sm font-mono font-semibold text-slate-100">
                        {cand.leftEntityLabel} <span className="text-slate-500">↔</span> {cand.rightEntityLabel}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
                      <span
                        className={
                          cand.status === 'confirmed'
                            ? 'text-emerald-400'
                            : cand.status === 'strong_candidate'
                            ? 'text-blue-400'
                            : cand.status === 'rejected'
                            ? 'text-red-400'
                            : 'text-amber-400'
                        }
                      >
                        {cand.status.toUpperCase()}
                      </span>
                      <span className="text-slate-300">{cand.confidenceScore}% conf</span>
                    </div>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">{cand.rationale}</p>
                  <div className="text-xs text-slate-400">
                    <span className="font-medium text-slate-300">Supporting Evidence:</span>{' '}
                    {cand.supportingEvidenceSummary}
                  </div>
                  {cand.conflictingSignals.length > 0 && (
                    <div className="text-xs text-amber-300 bg-amber-950/25 border border-amber-500/30 rounded-lg px-3 py-2">
                      Conflict / Caveat: {cand.conflictingSignals.join(' | ')}
                    </div>
                  )}

                  <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-2 border-t border-[#1E2945]">
                    <input
                      type="text"
                      value={resolutionNotes[cand.id] ?? cand.analystNote ?? ''}
                      onChange={(e) =>
                        setResolutionNotes((prev) => ({ ...prev, [cand.id]: e.target.value }))
                      }
                      placeholder="Analyst justification note..."
                      className="flex-1 h-8 px-3 bg-[#060913] border border-[#243254] rounded-md text-xs text-slate-100"
                    />
                    <div className="flex flex-wrap gap-1.5 shrink-0">
                      {(['confirmed', 'possible', 'insufficient', 'rejected'] as EntityResolutionStatus[]).map(
                        (st) => (
                          <button
                            key={st}
                            type="button"
                            disabled={savingResolutionId === cand.id}
                            onClick={() => handleResolutionDecision(cand, st)}
                            className={`px-2.5 py-1 text-[11px] font-mono rounded border transition-colors ${
                              cand.status === st
                                ? 'bg-blue-600/25 border-blue-500 text-blue-200'
                                : 'bg-[#060913] border-[#243254] hover:border-slate-500 text-slate-300'
                            }`}
                          >
                            {st.toUpperCase()}
                          </button>
                        )
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* TAB 3: Data Quality Warnings */}
      {activeTab === 'quality' && (
        <section className="space-y-3">
          {qualityAssessment.warnings.length === 0 ? (
            <div className="bg-[#0E1528] border border-emerald-500/30 rounded-xl p-8 text-center space-y-2">
              <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
              <div className="text-sm font-semibold text-slate-100">
                No Active Data Quality Warnings
              </div>
              <p className="text-xs text-slate-400">
                All synthesized investigations have fresh coverage without detected conflicts or missing adapters.
              </p>
            </div>
          ) : (
            qualityAssessment.warnings.map((w) => (
              <div
                key={w.id}
                className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-4 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                    {w.severity === 'critical' ? (
                      <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    )}
                    <span>{w.title}</span>
                  </div>
                  <span className="font-mono text-xs text-slate-400 uppercase">{w.type.replace(/_/g, ' ')}</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{w.description}</p>
                <div className="text-xs text-blue-300">Recommendation: {w.recommendation}</div>
              </div>
            ))
          )}
        </section>
      )}
    </div>
  );
}
