import React, { useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  BookmarkCheck,
  BookmarkPlus,
  CheckCircle2,
  Download,
  ExternalLink,
  FileJson,
  FileSpreadsheet,
  FileText,
  GitBranch,
  HelpCircle,
  Loader2,
  Network,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  expandCorrelationNode,
  refreshCorrelationAiAnalysis,
  runCorrelationAnalysis,
} from '../lib/osintApi';
import {
  downloadCorrelationCsv,
  downloadCorrelationJson,
  downloadCorrelationPdf,
} from '../lib/correlationExport';
import type {
  CorrelationEdge,
  CorrelationGraphResult,
  CorrelationNode,
  CorrelationNodeType,
  CorrelationSeed,
  CorrelationVerificationStatus,
  InvestigationResult,
  ModulePayload,
  SavedCorrelationRecord,
  SavedInvestigationRecord,
  TargetType,
} from '../types/osint';
import {
  CorrelationGraphCanvas,
  NODE_STYLE_MAP,
  type CorrelationGraphHandle,
} from './CorrelationGraphCanvas';

interface CorrelationAnalysisPageProps {
  sessionResults: InvestigationResult[];
  savedRecords: SavedInvestigationRecord[];
  savedCorrelations: SavedCorrelationRecord[];
  isAuthenticated: boolean;
  pendingSeeds?: { seeds: CorrelationSeed[]; nonce: number } | null;
  onConsumedPendingSeeds?: () => void;
  onGraphReady?: (graph: CorrelationGraphResult) => void;
  onSaveCorrelation: (graph: CorrelationGraphResult) => Promise<void>;
  onSignInRequest: () => void;
}

function detectSeedType(input: string): TargetType {
  const val = input.trim();
  if (/^https?:\/\//i.test(val)) return 'url';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) return 'email';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val) || val.includes(':')) return 'ip';
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(val) && !val.startsWith('.')) return 'domain';
  return 'username';
}

function isSafeHttpUrl(url?: string): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function recordToInvestigationResult(rec: SavedInvestigationRecord): InvestigationResult | null {
  if (!rec.details.moduleData) return null;
  return {
    id: rec.id,
    target: rec.target,
    normalizedTarget: rec.details.normalizedTarget || rec.target,
    targetType: rec.targetType,
    executedAt: rec.createdAt,
    dataMode: rec.dataMode,
    riskLevel: rec.riskLevel,
    riskScore: rec.riskScore,
    confidenceScore: rec.confidenceScore,
    summary: rec.summary,
    indicators: rec.details.indicators || [],
    sources: rec.details.sources || [],
    timeline: rec.details.timeline || [],
    module: { type: rec.targetType, data: rec.details.moduleData } as unknown as ModulePayload,
    disclaimer: rec.details.disclaimer,
  };
}

export function CorrelationAnalysisPage({
  sessionResults,
  savedRecords,
  savedCorrelations,
  isAuthenticated,
  pendingSeeds,
  onConsumedPendingSeeds,
  onGraphReady,
  onSaveCorrelation,
  onSignInRequest,
}: CorrelationAnalysisPageProps) {
  const graphRef = useRef<CorrelationGraphHandle | null>(null);

  const [objective, setObjective] = useState('');
  const [seedInput, setSeedInput] = useState('');
  const [seedType, setSeedType] = useState<TargetType | 'auto'>('auto');
  const [seeds, setSeeds] = useState<CorrelationSeed[]>([
    { target: 'github.com', targetType: 'domain' },
    { target: 'torvalds', targetType: 'username' },
  ]);
  const [selectedExistingIds, setSelectedExistingIds] = useState<string[]>([]);

  const [graph, setGraph] = useState<CorrelationGraphResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [expandingNodeId, setExpandingNodeId] = useState<string | null>(null);
  const [refreshingAi, setRefreshingAi] = useState(false);
  const [generatingPdf, setGeneratingPdf] = useState(false);
  const [savingFirestore, setSavingFirestore] = useState(false);
  const [savedCorrelationIds, setSavedCorrelationIds] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);

  // Graph interaction & filter state
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeEntityTypes, setActiveEntityTypes] = useState<Set<CorrelationNodeType>>(
    () => new Set(Object.keys(NODE_STYLE_MAP) as CorrelationNodeType[])
  );
  const [verificationFilter, setVerificationFilter] = useState<'all' | CorrelationVerificationStatus>('all');
  const [minConfidence, setMinConfidence] = useState(0);
  const [evidenceTab, setEvidenceTab] = useState<'edges' | 'nodes' | 'indicators' | 'sources'>('edges');

  const availableInvestigations = useMemo(() => {
    const map = new Map<string, InvestigationResult>();
    for (const s of sessionResults) {
      map.set(s.id, s);
    }
    for (const rec of savedRecords) {
      if (!map.has(rec.id)) {
        const converted = recordToInvestigationResult(rec);
        if (converted) map.set(rec.id, converted);
      }
    }
    return [...map.values()];
  }, [sessionResults, savedRecords]);

  const handleAddSeed = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = seedInput.trim();
    if (!raw) return;
    const resolvedType = seedType === 'auto' ? detectSeedType(raw) : seedType;
    const cleanVal = resolvedType === 'username' ? raw.replace(/^@+/, '') : raw;
    if (!seeds.some((s) => s.targetType === resolvedType && s.target.toLowerCase() === cleanVal.toLowerCase())) {
      setSeeds((prev) => [...prev, { target: cleanVal, targetType: resolvedType }].slice(0, 8));
    }
    setSeedInput('');
  };

  const handleRemoveSeed = (idx: number) => {
    setSeeds((prev) => prev.filter((_, i) => i !== idx));
  };

  const handleToggleExisting = (id: string) => {
    setSelectedExistingIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleRunCorrelation = async (overrideSeeds?: CorrelationSeed[], overrideObjective?: string) => {
    const activeSeeds = overrideSeeds || seeds;
    const imported = availableInvestigations.filter((inv) => selectedExistingIds.includes(inv.id));
    if (activeSeeds.length === 0 && imported.length === 0) {
      setError('Add at least one target or select an existing investigation to correlate.');
      return;
    }

    setError(null);
    setLoading(true);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);

    try {
      const result = await runCorrelationAnalysis({
        objective: (overrideObjective ?? objective).trim() || undefined,
        seeds: activeSeeds,
        existingInvestigations: imported,
        runAi: true,
      });
      setGraph(result);
      onGraphReady?.(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Correlation execution failed.');
    } finally {
      setLoading(false);
    }
  };

  React.useEffect(() => {
    if (pendingSeeds && pendingSeeds.seeds.length > 0) {
      setSeeds(pendingSeeds.seeds.slice(0, 8));
      onConsumedPendingSeeds?.();
      handleRunCorrelation(pendingSeeds.seeds.slice(0, 8));
    }
  }, [pendingSeeds?.nonce]);

  const handleExpandNode = async (node: CorrelationNode) => {
    if (!graph || !node.expandable || !node.expandTargetType || !node.expandQuery) return;
    setError(null);
    setExpandingNodeId(node.id);
    try {
      const updated = await expandCorrelationNode({
        correlationId: graph.id,
        graph,
        targetType: node.expandTargetType,
        target: node.expandQuery,
        runAi: false,
      });
      setGraph(updated);
      onGraphReady?.(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Node expansion failed.');
    } finally {
      setExpandingNodeId(null);
    }
  };

  const handleRefreshAi = async () => {
    if (!graph) return;
    setError(null);
    setRefreshingAi(true);
    try {
      const updated = await refreshCorrelationAiAnalysis({
        correlationId: graph.id,
        graph,
      });
      setGraph(updated);
      onGraphReady?.(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI analysis refresh failed.');
    } finally {
      setRefreshingAi(false);
    }
  };

  const handleGeneratePdf = async () => {
    if (!graph) return;
    setError(null);
    setGeneratingPdf(true);
    try {
      const snapshot = graphRef.current?.capturePngDataUrl() || null;
      await downloadCorrelationPdf(graph, snapshot);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate PDF report.');
    } finally {
      setGeneratingPdf(false);
    }
  };

  const handleSaveToFirestore = async () => {
    if (!graph) return;
    setError(null);
    setSavingFirestore(true);
    try {
      await onSaveCorrelation(graph);
      setSavedCorrelationIds((prev) => new Set([...prev, graph.id]));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save correlation to Firestore.');
    } finally {
      setSavingFirestore(false);
    }
  };

  const handleLoadSavedCorrelation = (rec: SavedCorrelationRecord) => {
    setError(null);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setGraph({
      id: rec.id,
      objective: rec.objective,
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
      seeds: rec.details.seeds,
      investigations: [],
      nodes: rec.details.nodes,
      edges: rec.details.edges,
      indicators: rec.details.indicators,
      sources: rec.details.sources,
      conflicts: rec.details.conflicts,
      missingInformation: rec.details.missingInformation,
      limitations: rec.details.limitations,
      metrics: rec.details.metrics,
      conclusion: rec.details.conclusion,
      aiAnalysis: rec.details.aiAnalysis,
      disclaimer: rec.details.disclaimer,
    });
    setSavedCorrelationIds((prev) => new Set([...prev, rec.id]));
  };

  const toggleEntityType = (type: CorrelationNodeType) => {
    setActiveEntityTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) {
        if (next.size > 1) next.delete(type);
      } else {
        next.add(type);
      }
      return next;
    });
  };

  const { filteredNodes, filteredEdges } = useMemo(() => {
    if (!graph) return { filteredNodes: [], filteredEdges: [] };
    const visibleNodeIds = new Set(
      graph.nodes
        .filter((n) => activeEntityTypes.has(n.type))
        .map((n) => n.id)
    );
    const edgesOut = graph.edges.filter((e) => {
      if (!visibleNodeIds.has(e.source) || !visibleNodeIds.has(e.target)) return false;
      if (verificationFilter !== 'all' && e.verificationStatus !== verificationFilter) return false;
      if (e.confidenceScore < minConfidence) return false;
      return true;
    });
    const nodesOut = graph.nodes.filter((n) => visibleNodeIds.has(n.id));
    return { filteredNodes: nodesOut, filteredEdges: edgesOut };
  }, [graph, activeEntityTypes, verificationFilter, minConfidence]);

  const selectedNode = useMemo(
    () => (graph && selectedNodeId ? graph.nodes.find((n) => n.id === selectedNodeId) || null : null),
    [graph, selectedNodeId]
  );

  const selectedEdge = useMemo(
    () => (graph && selectedEdgeId ? graph.edges.find((e) => e.id === selectedEdgeId) || null : null),
    [graph, selectedEdgeId]
  );

  const connectedEdgesForSelectedNode = useMemo(() => {
    if (!graph || !selectedNode) return [];
    return graph.edges.filter((e) => e.source === selectedNode.id || e.target === selectedNode.id);
  }, [graph, selectedNode]);

  const isSaved = Boolean(graph && (savedCorrelationIds.has(graph.id) || savedCorrelations.some((r) => r.id === graph.id)));

  return (
    <div className="space-y-6">
      {/* Target Builder & Investigation Setup */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-xl font-semibold text-slate-100">
              OSINT Correlation Engine & Interactive Intelligence Graph
            </h1>
            <p className="text-sm text-slate-400 max-w-3xl">
              Correlate domains, IP addresses, URLs, emails, usernames, DNS/TLS infrastructure, and public social profiles into an evidence-backed entity network with Gemini AI reasoning and branded PDF reporting.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                const preset: CorrelationSeed[] = [
                  { target: 'github.com', targetType: 'domain' },
                  { target: 'torvalds', targetType: 'username' },
                ];
                const obj = 'Correlate GitHub domain infrastructure and torvalds public developer footprint';
                setSeeds(preset);
                setObjective(obj);
                handleRunCorrelation(preset, obj);
              }}
              className="px-3 py-1.5 text-xs font-mono rounded-md bg-[#060913] border border-[#243254] hover:border-blue-500/60 text-slate-300 transition-colors whitespace-nowrap"
            >
              Preset: github.com + torvalds
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => {
                const preset: CorrelationSeed[] = [
                  { target: 'cloudflare.com', targetType: 'domain' },
                  { target: '1.1.1.1', targetType: 'ip' },
                  { target: 'nasa', targetType: 'username' },
                ];
                const obj = 'Correlate Cloudflare DNS/IP infrastructure and NASA public social presence';
                setSeeds(preset);
                setObjective(obj);
                handleRunCorrelation(preset, obj);
              }}
              className="px-3 py-1.5 text-xs font-mono rounded-md bg-[#060913] border border-[#243254] hover:border-blue-500/60 text-slate-300 transition-colors whitespace-nowrap"
            >
              Preset: cloudflare.com + 1.1.1.1 + nasa
            </button>
          </div>
        </div>

        {/* Investigation Objective */}
        <div className="space-y-1.5">
          <label htmlFor="corr-objective" className="text-xs font-medium text-slate-300">
            Investigation Objective
          </label>
          <input
            id="corr-objective"
            type="text"
            value={objective}
            onChange={(e) => setObjective(e.target.value)}
            placeholder="Describe the analytical goal (e.g. Assess shared infrastructure and verified public links across targets)..."
            className="w-full h-10 px-3.5 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-sm text-slate-100 placeholder:text-slate-500"
          />
        </div>

        {/* Add Target Form */}
        <form onSubmit={handleAddSeed} className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={seedInput}
            onChange={(e) => setSeedInput(e.target.value)}
            placeholder="Add domain, IPv4/IPv6, URL, email, or username to correlate..."
            className="flex-1 h-10 px-3.5 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-500"
          />
          <select
            aria-label="Target type"
            value={seedType}
            onChange={(e) => setSeedType(e.target.value as TargetType | 'auto')}
            className="h-10 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
          >
            <option value="auto">Auto-detect</option>
            <option value="domain">Domain</option>
            <option value="ip">IP Address</option>
            <option value="url">URL</option>
            <option value="email">Email</option>
            <option value="username">Username</option>
          </select>
          <button
            type="submit"
            disabled={!seedInput.trim() || seeds.length >= 8}
            className="h-10 px-4 bg-[#131C33] hover:bg-[#1B2747] border border-[#243254] disabled:opacity-40 text-slate-100 text-xs font-medium rounded-lg inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            Add Seed
          </button>
        </form>

        {/* Active Seeds & Existing Investigations Import */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            {seeds.length === 0 ? (
              <span className="text-xs text-slate-500">No new seed targets queued.</span>
            ) : (
              seeds.map((s, idx) => (
                <div
                  key={`${s.targetType}:${s.target}`}
                  className="inline-flex items-center gap-2 px-2.5 py-1 bg-[#060913] border border-[#243254] rounded-md text-xs font-mono text-slate-200"
                >
                  <span className="text-blue-400 uppercase">{s.targetType}</span>
                  <span>{s.target}</span>
                  <button
                    type="button"
                    onClick={() => handleRemoveSeed(idx)}
                    aria-label={`Remove ${s.target}`}
                    className="text-slate-500 hover:text-red-400 transition-colors"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              ))
            )}
          </div>

          <button
            type="button"
            onClick={() => handleRunCorrelation()}
            disabled={loading || (seeds.length === 0 && selectedExistingIds.length === 0)}
            className="h-10 px-5 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap shrink-0"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Network className="w-4 h-4" />}
            {loading ? 'Correlating Live OSINT...' : 'Run Correlation Engine'}
          </button>
        </div>

        {/* Optional Import from Recent Session / Firestore Investigations */}
        {availableInvestigations.length > 0 && (
          <div className="pt-3 border-t border-[#1E2945] space-y-2">
            <div className="text-xs font-medium text-slate-300">
              Include Already-Run Investigations ({availableInvestigations.length} available):
            </div>
            <div className="flex flex-wrap gap-2">
              {availableInvestigations.slice(0, 10).map((inv) => {
                const selected = selectedExistingIds.includes(inv.id);
                return (
                  <button
                    key={inv.id}
                    type="button"
                    onClick={() => handleToggleExisting(inv.id)}
                    className={`px-2.5 py-1 text-xs font-mono rounded-md border transition-colors ${
                      selected
                        ? 'bg-purple-950/40 border-purple-500/60 text-purple-200'
                        : 'bg-[#060913] border-[#1E2945] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {inv.targetType.toUpperCase()}: {inv.normalizedTarget}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Saved Firestore Correlation Cases Quick Loader */}
        {savedCorrelations.length > 0 && (
          <div className="pt-3 border-t border-[#1E2945] space-y-2">
            <div className="text-xs font-medium text-slate-300">
              Saved Correlation Workspaces ({savedCorrelations.length}):
            </div>
            <div className="flex flex-wrap gap-2">
              {savedCorrelations.slice(0, 6).map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => handleLoadSavedCorrelation(sc)}
                  className="px-2.5 py-1 text-xs font-mono rounded-md bg-[#060913] border border-[#1E2945] hover:border-blue-500/50 text-slate-300 transition-colors"
                >
                  {sc.seedTargets.slice(0, 3).join(' · ')} ({sc.totalNodes}n/{sc.totalEdges}e)
                </button>
              ))}
            </div>
          </div>
        )}

        {error && (
          <div className="bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3 flex items-start gap-3 text-xs text-red-200">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}
      </section>

      {/* Loading State */}
      {loading && (
        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-10 flex flex-col items-center justify-center gap-3 text-center">
          <Loader2 className="w-8 h-8 text-blue-400 animate-spin" />
          <div className="text-sm font-semibold text-slate-100">
            Running Live OSINT Correlation & Relationship Graph Construction
          </div>
          <p className="text-xs text-slate-400 max-w-lg">
            Executing live DNS, RDAP, TLS, IP, URL, email, and username discovery, deduplicating entities, verifying evidence links, and generating Gemini AI intelligence synthesis.
          </p>
        </section>
      )}

      {/* Empty State */}
      {!loading && !graph && (
        <section className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center space-y-2">
          <Network className="w-9 h-9 text-slate-600 mx-auto" />
          <div className="text-sm font-medium text-slate-200">Ready to Correlate Public OSINT Entities</div>
          <p className="text-xs text-slate-400 max-w-lg mx-auto">
            Add seeds above or pick a preset, then click Run Correlation Engine to build an interactive graph with verifiable node-edge evidence, confidence scoring, Gemini AI synthesis, and PDF exports.
          </p>
        </section>
      )}

      {/* Populated Correlation Workspace */}
      {!loading && graph && (
        <div className="space-y-6">
          {/* Overview Strip & Actions */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
            <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-[#1E2945] pb-4">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                  <span>ID: {graph.id}</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{new Date(graph.updatedAt).toLocaleString()}</span>
                </div>
                <h2 className="text-base font-semibold text-slate-100">{graph.objective}</h2>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleGeneratePdf}
                  disabled={generatingPdf}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap"
                >
                  {generatingPdf ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FileText className="w-3.5 h-3.5" />}
                  Generate PDF Report
                </button>
                <button
                  type="button"
                  onClick={() => downloadCorrelationJson(graph)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-[#060913] border border-[#243254] hover:border-blue-500/50 text-slate-200 transition-colors whitespace-nowrap"
                >
                  <FileJson className="w-3.5 h-3.5" />
                  JSON
                </button>
                <button
                  type="button"
                  onClick={() => downloadCorrelationCsv(graph)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-[#060913] border border-[#243254] hover:border-blue-500/50 text-slate-200 transition-colors whitespace-nowrap"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5" />
                  CSV
                </button>

                {isAuthenticated ? (
                  <button
                    type="button"
                    onClick={handleSaveToFirestore}
                    disabled={savingFirestore || isSaved}
                    className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${
                      isSaved
                        ? 'bg-emerald-950/30 border-emerald-500/40 text-emerald-300'
                        : 'bg-[#060913] border-[#243254] hover:border-purple-500/50 text-slate-200'
                    }`}
                  >
                    {savingFirestore ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : isSaved ? (
                      <BookmarkCheck className="w-3.5 h-3.5" />
                    ) : (
                      <BookmarkPlus className="w-3.5 h-3.5" />
                    )}
                    {isSaved ? 'Saved' : 'Save Case'}
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={onSignInRequest}
                    className="px-3 py-2 text-xs font-medium rounded-lg bg-purple-950/30 border border-purple-500/40 text-purple-200 hover:bg-purple-950/50 transition-colors whitespace-nowrap"
                  >
                    Sign In to Save Case
                  </button>
                )}
              </div>
            </div>

            {/* KPI Row: Confidence strictly separated from Security Risk */}
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
              <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1">
                <div className="text-xs text-slate-400">Entities Discovered</div>
                <div className="text-xl font-semibold font-mono tabular-nums text-slate-100">
                  {graph.metrics.totalNodes}
                </div>
                <div className="text-[11px] text-slate-400">
                  Across {graph.investigations.length || graph.seeds.length} investigation(s)
                </div>
              </div>

              <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1">
                <div className="text-xs text-slate-400">Evidence Relationships</div>
                <div className="text-xl font-semibold font-mono tabular-nums text-blue-400">
                  {graph.metrics.totalEdges}
                </div>
                <div className="text-[11px] font-mono tabular-nums text-slate-400">
                  {graph.metrics.verifiedEdges} verified · {graph.metrics.corroboratedEdges} corroborated ·{' '}
                  {graph.metrics.unconfirmedEdges} unconfirmed
                </div>
              </div>

              <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1">
                <div className="text-xs text-slate-400">Relationship Confidence</div>
                <div className="text-xl font-semibold font-mono tabular-nums text-purple-300">
                  {graph.metrics.correlationConfidenceScore}%
                </div>
                <div className="text-[11px] text-slate-400">
                  Weighted by source reliability & directness
                </div>
              </div>

              <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1">
                <div className="text-xs text-slate-400">Security Risk Posture (Separate)</div>
                <div
                  className={`text-xl font-semibold font-mono tabular-nums uppercase ${
                    graph.metrics.networkRiskLevel === 'critical' || graph.metrics.networkRiskLevel === 'high'
                      ? 'text-red-400'
                      : graph.metrics.networkRiskLevel === 'medium'
                      ? 'text-amber-400'
                      : 'text-emerald-400'
                  }`}
                >
                  {graph.metrics.networkRiskLevel} ({graph.metrics.networkRiskScore}/100)
                </div>
                <div className="text-[11px] text-slate-400">
                  Technical threat indicators only
                </div>
              </div>
            </div>
          </section>

          {/* Relationship Filters Bar */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-4 space-y-3">
            <div className="flex flex-col lg:flex-row lg:items-center gap-3">
              <div className="relative flex-1 min-w-[220px]">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search & highlight node in graph (domain, IP, handle, org)..."
                  className="w-full h-9 pl-9 pr-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs font-mono text-slate-100"
                />
              </div>

              <div className="flex items-center gap-1 p-1 bg-[#060913] border border-[#1E2945] rounded-lg overflow-x-auto">
                {(['all', 'verified', 'corroborated', 'unconfirmed'] as const).map((status) => (
                  <button
                    key={status}
                    type="button"
                    onClick={() => setVerificationFilter(status)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap capitalize ${
                      verificationFilter === status
                        ? 'bg-blue-600/20 text-blue-300'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {status}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2 text-xs text-slate-300 shrink-0">
                <label htmlFor="conf-slider" className="whitespace-nowrap">
                  Min Confidence:
                </label>
                <input
                  id="conf-slider"
                  type="range"
                  min={0}
                  max={90}
                  step={5}
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(Number(e.target.value))}
                  className="w-24 accent-blue-500"
                />
                <span className="font-mono tabular-nums w-9 text-right">{minConfidence}%</span>
              </div>
            </div>

            {/* Entity Type Filter Toggles */}
            <div className="flex flex-wrap items-center gap-1.5">
              {(Object.keys(NODE_STYLE_MAP) as CorrelationNodeType[]).map((type) => {
                const count = graph.nodes.filter((n) => n.type === type).length;
                if (count === 0) return null;
                const active = activeEntityTypes.has(type);
                const cfg = NODE_STYLE_MAP[type];
                return (
                  <button
                    key={type}
                    type="button"
                    onClick={() => toggleEntityType(type)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-md border transition-colors ${
                      active
                        ? 'bg-[#131C33] border-[#2B3B63] text-slate-100'
                        : 'bg-[#060913] border-[#1E2945] text-slate-500 opacity-60'
                    }`}
                  >
                    <span
                      className="w-2 h-2 rounded-sm"
                      style={{ backgroundColor: cfg.color }}
                      aria-hidden="true"
                    />
                    <span>{cfg.label}</span>
                    <span className="font-mono tabular-nums text-slate-400">{count}</span>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Central Graph + Right-Side Details Panel */}
          <section className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
            <div className="xl:col-span-8">
              <CorrelationGraphCanvas
                ref={graphRef}
                nodes={filteredNodes}
                edges={filteredEdges}
                selectedNodeId={selectedNodeId}
                selectedEdgeId={selectedEdgeId}
                searchQuery={searchQuery}
                onSelectNode={(n) => setSelectedNodeId(n ? n.id : null)}
                onSelectEdge={(e) => setSelectedEdgeId(e ? e.id : null)}
                onExpandNode={handleExpandNode}
              />
            </div>

            {/* Right-Side Indicator & Evidence Inspector */}
            <aside className="xl:col-span-4 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4 min-h-[540px]">
              {selectedNode ? (
                <div className="space-y-4">
                  <div className="border-b border-[#1E2945] pb-3 space-y-1.5">
                    <div className="flex items-center justify-between gap-2 text-xs font-mono">
                      <span className="uppercase" style={{ color: NODE_STYLE_MAP[selectedNode.type]?.color }}>
                        {NODE_STYLE_MAP[selectedNode.type]?.label || selectedNode.type}
                      </span>
                      <span className="text-slate-400 uppercase">{selectedNode.verificationStatus}</span>
                    </div>
                    <h3 className="text-base font-mono font-semibold text-slate-100 break-all">
                      {selectedNode.label}
                    </h3>
                    <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                      <span>Confidence: {selectedNode.confidenceScore}%</span>
                      <span aria-hidden="true">·</span>
                      <span>Risk: {selectedNode.riskLevel.toUpperCase()}</span>
                      <span aria-hidden="true">·</span>
                      <span>{selectedNode.confirmed ? 'Confirmed' : 'Unconfirmed'}</span>
                    </div>
                  </div>

                  {/* Node Action Buttons: Expand Branch & External Link */}
                  <div className="flex flex-wrap gap-2">
                    {selectedNode.expandable && selectedNode.expandTargetType && selectedNode.expandQuery && (
                      <button
                        type="button"
                        onClick={() => handleExpandNode(selectedNode)}
                        disabled={Boolean(expandingNodeId)}
                        className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white transition-colors whitespace-nowrap"
                      >
                        {expandingNodeId === selectedNode.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <GitBranch className="w-3.5 h-3.5" />
                        )}
                        {expandingNodeId === selectedNode.id
                          ? 'Expanding...'
                          : selectedNode.expanded
                          ? 'Re-Query Live OSINT'
                          : `Expand ${selectedNode.expandTargetType.toUpperCase()}`}
                      </button>
                    )}

                    {isSafeHttpUrl(selectedNode.externalUrl) && (
                      <a
                        href={selectedNode.externalUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-[#060913] border border-[#243254] hover:border-blue-500/50 text-blue-300 transition-colors whitespace-nowrap"
                      >
                        Open Public URL
                        <ExternalLink className="w-3.5 h-3.5" />
                      </a>
                    )}
                  </div>

                  {/* Attributes */}
                  {selectedNode.attributes.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                        Observed Attributes
                      </div>
                      <dl className="divide-y divide-[#1E2945] bg-[#060913] border border-[#1E2945] rounded-lg px-3">
                        {selectedNode.attributes.map((attr, idx) => (
                          <div key={`${attr.key}-${idx}`} className="py-2 flex justify-between gap-3 text-xs">
                            <dt className="text-slate-400 shrink-0">{attr.key}</dt>
                            <dd className="font-mono text-slate-200 text-right break-all">{attr.value}</dd>
                          </div>
                        ))}
                      </dl>
                    </div>
                  )}

                  {/* Sources */}
                  <div className="space-y-1">
                    <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Attributing Sources
                    </div>
                    <div className="text-xs font-mono text-slate-400">{selectedNode.sources.join(' · ')}</div>
                  </div>

                  {/* Connected Relationships */}
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Connected Relationships ({connectedEdgesForSelectedNode.length})
                    </div>
                    <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                      {connectedEdgesForSelectedNode.map((edge) => {
                        const otherId = edge.source === selectedNode.id ? edge.target : edge.source;
                        const otherNode = graph.nodes.find((n) => n.id === otherId);
                        return (
                          <button
                            key={edge.id}
                            type="button"
                            onClick={() => {
                              setSelectedNodeId(null);
                              setSelectedEdgeId(edge.id);
                            }}
                            className="w-full text-left p-2.5 rounded-lg bg-[#060913] border border-[#1E2945] hover:border-blue-500/50 transition-colors space-y-1"
                          >
                            <div className="flex items-center justify-between gap-2 text-xs">
                              <span className="font-medium text-blue-300">{edge.label}</span>
                              <span className="font-mono tabular-nums text-slate-400">
                                {edge.confidenceScore}% ({edge.verificationStatus})
                              </span>
                            </div>
                            <div className="text-xs font-mono text-slate-200 truncate">
                              {otherNode?.label || otherId}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              ) : selectedEdge ? (
                <div className="space-y-4">
                  <div className="border-b border-[#1E2945] pb-3 space-y-1.5">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-purple-300 uppercase">{selectedEdge.relationshipType.replace(/_/g, ' ')}</span>
                      <span className="text-slate-400 uppercase">{selectedEdge.verificationStatus}</span>
                    </div>
                    <h3 className="text-base font-semibold text-slate-100">{selectedEdge.label}</h3>
                    <div className="text-xs font-mono text-slate-400 break-all">
                      {graph.nodes.find((n) => n.id === selectedEdge.source)?.label || selectedEdge.source}{' '}
                      <span className="text-slate-500">-&gt;</span>{' '}
                      {graph.nodes.find((n) => n.id === selectedEdge.target)?.label || selectedEdge.target}
                    </div>
                  </div>

                  <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Relationship Confidence</span>
                      <span className="font-mono font-semibold tabular-nums text-slate-100">
                        {selectedEdge.confidenceScore}% ({selectedEdge.confidenceLevel.toUpperCase()})
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400">
                      Source Reliability: {selectedEdge.confidenceFactors.sourceReliability}% · Directness:{' '}
                      {selectedEdge.confidenceFactors.evidenceDirectness}% · Verification Weight:{' '}
                      {selectedEdge.confidenceFactors.verificationWeight}%
                    </div>
                    <p className="text-slate-300 leading-relaxed">{selectedEdge.confidenceFactors.rationale}</p>
                  </div>

                  <div className="space-y-1 text-xs">
                    <div className="font-semibold text-slate-300 uppercase tracking-wider">Supporting Evidence</div>
                    <p className="text-slate-200 bg-[#060913] border border-[#1E2945] rounded-lg p-3 leading-relaxed">
                      {selectedEdge.evidence}
                    </p>
                  </div>

                  <div className="space-y-1 text-xs">
                    <div className="font-semibold text-slate-300 uppercase tracking-wider">Why It Matters</div>
                    <p className="text-slate-300 leading-relaxed">{selectedEdge.explanation}</p>
                  </div>

                  <div className="text-xs font-mono text-slate-400 space-y-1 pt-2 border-t border-[#1E2945]">
                    <div>Source: {selectedEdge.dataSource}</div>
                    <div>Timestamp: {new Date(selectedEdge.timestamp).toLocaleString()}</div>
                  </div>
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="border-b border-[#1E2945] pb-3">
                    <h3 className="text-sm font-semibold text-slate-100">Indicator & Relationship Inspector</h3>
                    <p className="text-xs text-slate-400 mt-1">
                      Select any node or edge in the graph to inspect supporting evidence, confidence scoring math, and live branch expansion controls.
                    </p>
                  </div>

                  {graph.conflicts.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-amber-300 uppercase tracking-wider">
                        Conflicting Evidence ({graph.conflicts.length})
                      </div>
                      <div className="space-y-2">
                        {graph.conflicts.map((c) => (
                          <div key={c.id} className="bg-amber-950/20 border border-amber-500/30 rounded-lg p-3 text-xs space-y-1">
                            <div className="font-medium text-amber-200">{c.title}</div>
                            <p className="text-slate-300 leading-relaxed">{c.description}</p>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {graph.missingInformation.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                        Missing / Gated Information ({graph.missingInformation.length})
                      </div>
                      <ul className="space-y-1.5 text-xs text-slate-400 max-h-56 overflow-y-auto pr-1">
                        {graph.missingInformation.slice(0, 12).map((item, idx) => (
                          <li key={idx} className="bg-[#060913] border border-[#1E2945] rounded-md px-2.5 py-2">
                            {item}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="space-y-1.5 pt-2 border-t border-[#1E2945]">
                    <div className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Analytical Conclusion
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">{graph.conclusion}</p>
                  </div>
                </div>
              )}
            </aside>
          </section>

          {/* Gemini AI Intelligence Analysis Section */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1E2945] pb-4">
              <div className="flex items-center gap-2.5">
                <Sparkles className="w-5 h-5 text-purple-400 shrink-0" />
                <div>
                  <h3 className="text-base font-semibold text-slate-100">
                    Gemini AI Intelligence Synthesis
                  </h3>
                  <div className="text-xs font-mono text-slate-400">
                    {graph.aiAnalysis.status === 'available'
                      ? `Model: ${graph.aiAnalysis.model} · Generated ${graph.aiAnalysis.generatedAt ? new Date(graph.aiAnalysis.generatedAt).toLocaleString() : ''} · Strictly grounded in supplied evidence`
                      : `Status: ${graph.aiAnalysis.status.toUpperCase()}`}
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={handleRefreshAi}
                disabled={refreshingAi}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-purple-950/30 border border-purple-500/40 hover:bg-purple-950/50 text-purple-200 transition-colors whitespace-nowrap self-start sm:self-auto"
              >
                {refreshingAi ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <RefreshCw className="w-3.5 h-3.5" />}
                {refreshingAi ? 'Analyzing...' : 'Refresh AI Analysis'}
              </button>
            </div>

            {graph.aiAnalysis.status !== 'available' ? (
              <div className="bg-amber-950/20 border border-amber-500/35 rounded-lg p-4 flex items-start gap-3 text-xs text-amber-200">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <div className="font-semibold">Gemini AI Analysis Unavailable</div>
                  <p className="text-slate-300 leading-relaxed">
                    {graph.aiAnalysis.error ||
                      'AI synthesis is unavailable for this workspace. Deterministic correlation nodes, edges, confidence scores, and PDF export remain fully operational.'}
                  </p>
                </div>
              </div>
            ) : (
              <div className="space-y-6">
                <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-4 space-y-1.5">
                  <div className="text-xs font-semibold text-purple-300 uppercase tracking-wider">
                    Executive Intelligence Brief
                  </div>
                  <p className="text-sm text-slate-200 leading-relaxed">{graph.aiAnalysis.executiveSummary}</p>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Key Findings */}
                  <div className="space-y-3">
                    <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Key Findings ({graph.aiAnalysis.keyFindings.length})
                    </h4>
                    <div className="space-y-2.5">
                      {graph.aiAnalysis.keyFindings.map((f, idx) => (
                        <div key={idx} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1.5">
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="font-semibold text-slate-100">{f.title}</span>
                            <span className="font-mono text-blue-300">{f.confidence}</span>
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed">{f.detail}</p>
                          <div className="text-[11px] font-mono text-slate-500">
                            Sources: {f.supportingSources.join(', ') || 'Supplied Telemetry'}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Relationship Analysis */}
                  <div className="space-y-3">
                    <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Relationship Analysis ({graph.aiAnalysis.relationshipAnalysis.length})
                    </h4>
                    <div className="space-y-2.5">
                      {graph.aiAnalysis.relationshipAnalysis.map((r, idx) => (
                        <div key={idx} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 space-y-1.5">
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="font-semibold text-slate-100">{r.connection}</span>
                            <span className="font-mono text-purple-300">{r.confidenceAssessment}</span>
                          </div>
                          <p className="text-xs text-slate-300 leading-relaxed">{r.significance}</p>
                          <div className="text-[11px] text-slate-400">Limitation: {r.limitations}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Risk Indicators & Recommendations */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-2 border-t border-[#1E2945]">
                  <div className="space-y-2.5">
                    <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Suspicious Patterns & Caveats ({graph.aiAnalysis.suspiciousPatterns.length})
                    </h4>
                    {graph.aiAnalysis.suspiciousPatterns.length === 0 ? (
                      <p className="text-xs text-slate-400">
                        No suspicious patterns identified across supplied technical indicators.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {graph.aiAnalysis.suspiciousPatterns.map((sp, idx) => (
                          <div key={idx} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 space-y-1 text-xs">
                            <div className="flex justify-between font-semibold text-slate-100">
                              <span>{sp.indicator}</span>
                              <span className="font-mono text-amber-300 uppercase">{sp.severity}</span>
                            </div>
                            <p className="text-slate-300">{sp.evidence}</p>
                            <div className="text-[11px] text-slate-400">Caveat: {sp.caveat}</div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  <div className="space-y-2.5">
                    <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider">
                      Analyst Recommendations & Intelligence Gaps
                    </h4>
                    <ul className="space-y-1.5 text-xs text-slate-300">
                      {graph.aiAnalysis.recommendations.map((rec, idx) => (
                        <li key={idx} className="bg-[#060913] border border-[#1E2945] rounded-lg px-3 py-2">
                          {rec}
                        </li>
                      ))}
                    </ul>
                    {graph.aiAnalysis.conflictingEvidence.length > 0 && (
                      <div className="text-xs text-amber-300 space-y-1 pt-1">
                        <div className="font-semibold">AI-Flagged Conflicts:</div>
                        {graph.aiAnalysis.conflictingEvidence.map((ce, idx) => (
                          <div key={idx} className="text-slate-300">• {ce}</div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Evidence Viewer & Attribution Ledger */}
          <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-[#1E2945] flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-slate-100">Evidence & Attribution Ledger</h3>
              <div className="flex items-center gap-1 p-1 bg-[#060913] border border-[#1E2945] rounded-lg overflow-x-auto">
                {(
                  [
                    ['edges', `Relationships (${graph.edges.length})`],
                    ['nodes', `Entities (${graph.nodes.length})`],
                    ['indicators', `Risk Indicators (${graph.indicators.length})`],
                    ['sources', `Sources (${graph.sources.length})`],
                  ] as const
                ).map(([tabId, label]) => (
                  <button
                    key={tabId}
                    type="button"
                    onClick={() => setEvidenceTab(tabId)}
                    className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                      evidenceTab === tabId
                        ? 'bg-blue-600/20 text-blue-300'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {evidenceTab === 'edges' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                    <tr>
                      <th className="py-3 px-4 font-medium">Connection</th>
                      <th className="py-3 px-4 font-medium">Relationship</th>
                      <th className="py-3 px-4 font-medium">Status</th>
                      <th className="py-3 px-4 font-medium text-right">Confidence</th>
                      <th className="py-3 px-4 font-medium">Supporting Evidence & Source</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2945]">
                    {filteredEdges.map((e) => {
                      const sLabel = graph.nodes.find((n) => n.id === e.source)?.label || e.source;
                      const tLabel = graph.nodes.find((n) => n.id === e.target)?.label || e.target;
                      return (
                        <tr
                          key={e.id}
                          onClick={() => {
                            setSelectedNodeId(null);
                            setSelectedEdgeId(e.id);
                          }}
                          className="hover:bg-[#131C33]/60 cursor-pointer transition-colors"
                        >
                          <td className="py-3 px-4 font-mono text-slate-200">
                            <span className="break-all">{sLabel}</span>{' '}
                            <span className="text-slate-500">-&gt;</span>{' '}
                            <span className="break-all">{tLabel}</span>
                          </td>
                          <td className="py-3 px-4 font-medium text-blue-300 whitespace-nowrap">{e.label}</td>
                          <td className="py-3 px-4 font-mono uppercase whitespace-nowrap">
                            {e.verificationStatus === 'verified' ? (
                              <span className="inline-flex items-center gap-1 text-emerald-400">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                Verified
                              </span>
                            ) : e.verificationStatus === 'corroborated' ? (
                              <span className="inline-flex items-center gap-1 text-purple-300">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                Corroborated
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-amber-400">
                                <HelpCircle className="w-3.5 h-3.5" />
                                Unconfirmed
                              </span>
                            )}
                          </td>
                          <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                            {e.confidenceScore}%
                          </td>
                          <td className="py-3 px-4 text-slate-300 max-w-md">
                            <div>{e.evidence}</div>
                            <div className="text-[11px] font-mono text-slate-500 mt-0.5">{e.dataSource}</div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {evidenceTab === 'nodes' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                    <tr>
                      <th className="py-3 px-4 font-medium">Entity</th>
                      <th className="py-3 px-4 font-medium">Type</th>
                      <th className="py-3 px-4 font-medium">Attribution</th>
                      <th className="py-3 px-4 font-medium text-right">Confidence</th>
                      <th className="py-3 px-4 font-medium">Sources</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2945]">
                    {filteredNodes.map((n) => (
                      <tr
                        key={n.id}
                        onClick={() => {
                          setSelectedEdgeId(null);
                          setSelectedNodeId(n.id);
                        }}
                        className="hover:bg-[#131C33]/60 cursor-pointer transition-colors"
                      >
                        <td className="py-3 px-4 font-mono text-slate-100 break-all">{n.label}</td>
                        <td className="py-3 px-4 font-mono uppercase text-slate-300 whitespace-nowrap">
                          {NODE_STYLE_MAP[n.type]?.label || n.type}
                        </td>
                        <td className="py-3 px-4 font-mono uppercase whitespace-nowrap text-slate-300">
                          {n.confirmed ? 'Confirmed' : 'Unconfirmed'}
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                          {n.confidenceScore}%
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400">{n.sources.join(', ')}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {evidenceTab === 'indicators' && (
              <div className="p-5 space-y-2.5">
                {graph.indicators.length === 0 ? (
                  <p className="text-xs text-slate-400">No risk or informational indicators triggered.</p>
                ) : (
                  graph.indicators.map((ind) => (
                    <div key={ind.id} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5 text-xs space-y-1">
                      <div className="flex justify-between gap-2 font-semibold text-slate-100">
                        <span>{ind.title}</span>
                        <span className="font-mono uppercase text-slate-400">
                          {ind.severity} (+{ind.scoreImpact} risk)
                        </span>
                      </div>
                      <p className="text-slate-300">{ind.description}</p>
                      <div className="font-mono text-slate-400">
                        Evidence: {ind.evidence} · Source: {ind.source}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {evidenceTab === 'sources' && (
              <div className="p-5 space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {graph.sources.map((src, idx) => (
                    <div key={`${src.name}-${idx}`} className="bg-[#060913] border border-[#1E2945] rounded-lg p-3 text-xs space-y-1">
                      <div className="flex justify-between font-medium text-slate-100">
                        <span>{src.name}</span>
                        <span className="font-mono uppercase text-slate-400">{src.status}</span>
                      </div>
                      <p className="text-slate-400">{src.note}</p>
                    </div>
                  ))}
                </div>
                <div className="text-xs text-slate-400 border-t border-[#1E2945] pt-3 space-y-1">
                  <div className="font-semibold text-slate-300">Scope & Methodology Limitations</div>
                  {graph.limitations.map((l, idx) => (
                    <div key={idx}>• {l}</div>
                  ))}
                </div>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
