import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitFork,
  Layers,
  Loader2,
  Play,
  Plus,
  Search,
  Trash2,
} from 'lucide-react';
import { runLiveInvestigation } from '../lib/osintApi';
import type { CorrelationSeed, InvestigationResult, TargetType, UsernameSearchScope } from '../types/osint';

interface NewInvestigationPageProps {
  defaultUsernameScope: UsernameSearchScope;
  onResultReady: (result: InvestigationResult) => void;
  onOpenModuleWithQuery: (type: TargetType, target: string) => void;
  onLaunchCorrelation: (seeds: CorrelationSeed[]) => void;
}

function detectTargetType(input: string): TargetType {
  const val = input.trim();
  if (/^https?:\/\//i.test(val)) return 'url';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) return 'email';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val) || val.includes(':')) return 'ip';
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(val) && !val.startsWith('.')) return 'domain';
  return 'username';
}

interface BatchQueueItem {
  id: string;
  target: string;
  targetType: TargetType;
  status: 'pending' | 'running' | 'completed' | 'error';
  error?: string;
  result?: InvestigationResult;
}

export function NewInvestigationPage({
  defaultUsernameScope,
  onResultReady,
  onOpenModuleWithQuery,
  onLaunchCorrelation,
}: NewInvestigationPageProps) {
  const [singleTarget, setSingleTarget] = useState('');
  const [singleType, setSingleType] = useState<TargetType | 'auto'>('auto');

  const [batchText, setBatchText] = useState('');
  const [queue, setQueue] = useState<BatchQueueItem[]>([]);
  const [runningBatch, setRunningBatch] = useState(false);

  const handleSingleLaunch = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = singleTarget.trim();
    if (!trimmed) return;
    const resolved = singleType === 'auto' ? detectTargetType(trimmed) : singleType;
    onOpenModuleWithQuery(resolved, trimmed);
  };

  const handleParseBatch = () => {
    const lines = batchText
      .split(/[\n,]+/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (lines.length === 0) return;

    const existingSet = new Set(queue.map((q) => `${q.targetType}:${q.target.toLowerCase()}`));
    const additions: BatchQueueItem[] = [];
    for (const line of lines.slice(0, 12)) {
      const targetType = detectTargetType(line);
      const key = `${targetType}:${line.toLowerCase()}`;
      if (!existingSet.has(key)) {
        existingSet.add(key);
        additions.push({
          id: `q_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          target: line,
          targetType,
          status: 'pending',
        });
      }
    }
    setQueue((prev) => [...prev, ...additions].slice(0, 15));
    setBatchText('');
  };

  const handleRunBatch = async () => {
    const pendingItems = queue.filter((q) => q.status === 'pending' || q.status === 'error');
    if (pendingItems.length === 0) return;
    setRunningBatch(true);

    for (const item of pendingItems) {
      setQueue((prev) =>
        prev.map((q) => (q.id === item.id ? { ...q, status: 'running', error: undefined } : q))
      );
      try {
        const result = await runLiveInvestigation(item.targetType, item.target, {
          scope: defaultUsernameScope,
        });
        onResultReady(result);
        setQueue((prev) =>
          prev.map((q) => (q.id === item.id ? { ...q, status: 'completed', result } : q))
        );
      } catch (err) {
        setQueue((prev) =>
          prev.map((q) =>
            q.id === item.id
              ? {
                  ...q,
                  status: 'error',
                  error: err instanceof Error ? err.message : 'Investigation failed.',
                }
              : q
          )
        );
      }
    }

    setRunningBatch(false);
  };

  const handleCorrelateQueue = () => {
    const seeds: CorrelationSeed[] = queue.map((q) => ({
      target: q.target,
      targetType: q.targetType,
    }));
    if (seeds.length > 0) {
      onLaunchCorrelation(seeds);
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-2">
        <h1 className="text-xl font-semibold text-slate-100">New OSINT Investigation Launcher</h1>
        <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
          Launch an immediate single-target module scan with automatic indicator classification, or queue multiple
          domains, IPs, URLs, emails, and handles for sequential collection and cross-entity correlation.
        </p>
      </section>

      {/* Single Target Instant Launcher */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
          <h2 className="text-sm font-semibold text-slate-100">Single-Target Live Dispatch</h2>
          <span className="text-xs font-mono text-slate-400">
            Detected Type:{' '}
            <span className="text-blue-400">
              {singleTarget.trim()
                ? (singleType === 'auto' ? detectTargetType(singleTarget) : singleType).toUpperCase()
                : 'AUTO'}
            </span>
          </span>
        </div>

        <form onSubmit={handleSingleLaunch} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={singleTarget}
              onChange={(e) => setSingleTarget(e.target.value)}
              placeholder="e.g. cloudflare.com, 1.1.1.1, https://example.com, security@github.com, torvalds"
              className="w-full h-11 pl-10 pr-4 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <select
            aria-label="Select target type"
            value={singleType}
            onChange={(e) => setSingleType(e.target.value as TargetType | 'auto')}
            className="h-11 px-3 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
          >
            <option value="auto">Auto-detect Type</option>
            <option value="domain">Domain</option>
            <option value="ip">IPv4 / IPv6</option>
            <option value="url">URL</option>
            <option value="email">Email Address</option>
            <option value="username">Username</option>
          </select>

          <button
            type="submit"
            disabled={!singleTarget.trim()}
            className="h-11 px-5 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-medium rounded-lg inline-flex items-center justify-center gap-2 whitespace-nowrap transition-colors"
          >
            Open &amp; Execute
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>
      </section>

      {/* Batch Multi-Target Queue */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#1E2945] pb-3">
          <div className="flex items-center gap-2.5">
            <Layers className="w-4 h-4 text-purple-400" />
            <h2 className="text-sm font-semibold text-slate-100">Multi-Target Collection Queue</h2>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {queue.length} queued · {queue.filter((q) => q.status === 'completed').length} completed
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3">
            <label htmlFor="batch-targets-input" className="block text-xs text-slate-300 font-medium">
              Paste one indicator per line (or comma-separated)
            </label>
            <textarea
              id="batch-targets-input"
              rows={5}
              value={batchText}
              onChange={(e) => setBatchText(e.target.value)}
              placeholder={`github.com\n140.82.121.4\nsecurity@github.com\noctocat`}
              className="w-full p-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs font-mono text-slate-100 placeholder:text-slate-500"
            />
            <button
              type="button"
              onClick={handleParseBatch}
              disabled={!batchText.trim() || runningBatch}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 disabled:opacity-40 text-slate-100 transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Targets to Queue
            </button>
          </div>

          <div className="lg:col-span-7 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-300">Active Queue</span>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleRunBatch}
                  disabled={
                    runningBatch ||
                    queue.filter((q) => q.status === 'pending' || q.status === 'error').length === 0
                  }
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white transition-colors"
                >
                  {runningBatch ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      Collecting...
                    </>
                  ) : (
                    <>
                      <Play className="w-3.5 h-3.5" />
                      Execute Queue
                    </>
                  )}
                </button>

                <button
                  type="button"
                  onClick={handleCorrelateQueue}
                  disabled={queue.length === 0 || runningBatch}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-purple-600/25 border border-purple-500/40 hover:bg-purple-600/35 disabled:opacity-40 text-purple-200 transition-colors"
                >
                  <GitFork className="w-3.5 h-3.5" />
                  Correlate All Targets
                </button>
              </div>
            </div>

            {queue.length === 0 ? (
              <div className="bg-[#060913] border border-dashed border-[#1E2945] rounded-lg p-6 text-center text-xs text-slate-400">
                No queued indicators. Paste targets on the left to build a multi-target collection batch.
              </div>
            ) : (
              <div className="divide-y divide-[#1E2945] bg-[#060913] border border-[#1E2945] rounded-lg max-h-[300px] overflow-y-auto">
                {queue.map((item) => (
                  <div key={item.id} className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-blue-400 uppercase">{item.targetType}</span>
                        <span className="font-mono text-slate-100 truncate">{item.target}</span>
                      </div>
                      {item.error && <div className="text-[11px] text-red-400">{item.error}</div>}
                      {item.result && (
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                          Risk: {item.result.riskLevel.toUpperCase()} ({item.result.riskScore}/100) · Confidence:{' '}
                          {item.result.confidenceScore}%
                        </div>
                      )}
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      {item.status === 'running' && <Loader2 className="w-3.5 h-3.5 text-blue-400 animate-spin" />}
                      {item.status === 'completed' && <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}
                      {item.status === 'error' && <AlertTriangle className="w-3.5 h-3.5 text-red-400" />}
                      {item.status === 'pending' && (
                        <span className="font-mono text-[11px] text-slate-500">PENDING</span>
                      )}

                      {!runningBatch && (
                        <button
                          type="button"
                          onClick={() => setQueue((prev) => prev.filter((q) => q.id !== item.id))}
                          title="Remove from queue"
                          className="text-slate-500 hover:text-red-400 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
