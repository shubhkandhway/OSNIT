import React, { useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, FlaskConical, HelpCircle, Loader2, Lock, Play, XCircle } from 'lucide-react';
import {
  fetchSampleInvestigation,
  runLiveInvestigation,
  streamUsernameInvestigation,
  type UsernameStreamProgress,
} from '../lib/osintApi';
import type { InvestigationResult, TargetType, UsernamePlatformResult, UsernameSearchScope } from '../types/osint';
import { InvestigationReportView } from './InvestigationReportView';
import { PlatformLogo } from './PlatformLogo';

interface ModuleConfig {
  title: string;
  description: string;
  placeholder: string;
  examples: string[];
  sourcesSummary: string;
}

const MODULE_CONFIG: Record<TargetType, ModuleConfig> = {
  domain: {
    title: 'Domain Intelligence',
    description:
      'Analyze public DNS records (A, AAAA, MX, NS, TXT, SPF, DMARC), RDAP/WHOIS registration metadata, and live TLS X.509 certificates.',
    placeholder: 'Enter domain name (e.g. cloudflare.com)',
    examples: ['cloudflare.com', 'github.com', 'wikipedia.org'],
    sourcesSummary: 'Public DNS · IANA RDAP · Port 443 TLS Handshake · Optional VirusTotal v3',
  },
  ip: {
    title: 'IP Address Intelligence',
    description:
      'Inspect IPv4/IPv6 network ownership, geolocation, ASN routing, Reverse DNS (PTR), and RDAP abuse contacts.',
    placeholder: 'Enter public IPv4 or IPv6 address (e.g. 1.1.1.1)',
    examples: ['1.1.1.1', '8.8.8.8', '9.9.9.9'],
    sourcesSummary: 'IANA Classifier · Reverse DNS PTR · ipwho.is · IANA RDAP · Optional AbuseIPDB',
  },
  url: {
    title: 'URL Reputation & Scanner',
    description:
      'Evaluate lexical phishing signals, trace HTTP redirects safely with SSRF guards, inspect security headers, and check OpenPhish community feeds.',
    placeholder: 'Enter HTTP or HTTPS URL (e.g. https://example.com)',
    examples: ['https://example.com', 'https://github.com'],
    sourcesSummary: 'Lexical Analyzer · SSRF-Guarded HTTP Inspector · TLS Verifier · OpenPhish Feed',
  },
  email: {
    title: 'Email Address & Posture Analysis',
    description:
      'Validate RFC syntax, detect disposable or role-based addresses, audit domain MX/SPF/DMARC security, and check public Gravatar presence.',
    placeholder: 'Enter email address (e.g. security@github.com)',
    examples: ['security@github.com', 'support@mailinator.com'],
    sourcesSummary: 'RFC Syntax · Kickbox Disposable API · DNS MX/SPF/DMARC · Gravatar Public Hash',
  },
  username: {
    title: 'Username Intelligence',
    description:
      'Discover public accounts across social, developer, and registry platforms via Maigret, Sherlock, and official platform APIs with strict verification and public profile enrichment.',
    placeholder: 'Enter username handle (e.g. nasa)',
    examples: ['nasa', 'github', 'torvalds', 'durov'],
    sourcesSummary:
      'Maigret · Sherlock · Official APIs & Public Verifiers (GitHub, Instagram, X, YouTube, TikTok, Reddit, Pinterest, Telegram, Facebook + 30–95+ sites)',
  },
};

interface StreamPlatformState {
  platformId: string;
  platform: string;
  status: 'checking' | UsernamePlatformResult['status'];
  latencyMs?: number;
}

interface ModuleInvestigationPageProps {
  targetType: TargetType;
  pendingQuery?: { type: TargetType; query: string; nonce: number } | null;
  activeResult: InvestigationResult | null;
  isAuthenticated: boolean;
  savedIds: Set<string>;
  onConsumedPendingQuery: () => void;
  onResultReady: (result: InvestigationResult) => void;
  onSaveResult: (result: InvestigationResult) => Promise<void>;
  onSignInRequest: () => void;
}

export function ModuleInvestigationPage({
  targetType,
  pendingQuery,
  activeResult,
  isAuthenticated,
  savedIds,
  onConsumedPendingQuery,
  onResultReady,
  onSaveResult,
  onSignInRequest,
}: ModuleInvestigationPageProps) {
  const cfg = MODULE_CONFIG[targetType];
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [loadingSample, setLoadingSample] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [activeTargetLabel, setActiveTargetLabel] = useState('');
  const [streamTotal, setStreamTotal] = useState(38);
  const [streamOrder, setStreamOrder] = useState<string[]>([]);
  const [streamPlatforms, setStreamPlatforms] = useState<Record<string, StreamPlatformState>>({});
  const [engineStatus, setEngineStatus] = useState<string | null>(null);
  const [usernameScope, setUsernameScope] = useState<UsernameSearchScope>('standard');
  const streamCleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      streamCleanupRef.current?.();
      streamCleanupRef.current = null;
    };
  }, [targetType]);

  const executeLive = async (value: string, overrideScope?: UsernameSearchScope) => {
    const trimmed = value.trim();
    if (!trimmed) return;
    const effectiveScope = overrideScope || usernameScope;

    streamCleanupRef.current?.();
    streamCleanupRef.current = null;
    setError(null);
    setLoading(true);
    setActiveTargetLabel(trimmed.replace(/^@+/, ''));

    if (targetType === 'username') {
      setStreamTotal(effectiveScope === 'expanded' ? 96 : 38);
      setStreamOrder([]);
      setStreamPlatforms({});
      setEngineStatus(null);

      streamCleanupRef.current = streamUsernameInvestigation(
        trimmed,
        {
          onProgress: (evt: UsernameStreamProgress) => {
            if (evt.totalPlatforms > 0) {
              setStreamTotal(evt.totalPlatforms);
            }
            if (evt.type === 'engine_status' && evt.message) {
              setEngineStatus(evt.message);
            } else if (evt.type === 'init' && evt.message) {
              setEngineStatus(evt.message);
            } else if (evt.type === 'platform_start' && evt.platformId && evt.platform) {
              const id = evt.platformId;
              const name = evt.platform;
              setStreamOrder((prev) => (prev.includes(id) ? prev : [...prev, id]));
              setStreamPlatforms((prev) => ({
                ...prev,
                [id]: prev[id] || { platformId: id, platform: name, status: 'checking' },
              }));
            } else if (evt.type === 'platform_result' && evt.result) {
              const r = evt.result;
              setStreamOrder((prev) => (prev.includes(r.platformId) ? prev : [...prev, r.platformId]));
              setStreamPlatforms((prev) => ({
                ...prev,
                [r.platformId]: {
                  platformId: r.platformId,
                  platform: r.platform,
                  status: r.status,
                  latencyMs: r.latencyMs,
                },
              }));
            }
          },
          onComplete: (res) => {
            streamCleanupRef.current = null;
            setLoading(false);
            onResultReady(res);
          },
          onError: (message) => {
            streamCleanupRef.current = null;
            setLoading(false);
            setError(message);
          },
        },
        { scope: effectiveScope }
      );
      return;
    }

    try {
      const res = await runLiveInvestigation(targetType, trimmed);
      onResultReady(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Investigation request failed.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (pendingQuery && pendingQuery.type === targetType) {
      setInput(pendingQuery.query);
      onConsumedPendingQuery();
      executeLive(pendingQuery.query);
    }
  }, [pendingQuery?.nonce, targetType]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    executeLive(input);
  };

  const handleLoadSample = async () => {
    setError(null);
    setLoadingSample(true);
    try {
      const sample = await fetchSampleInvestigation(targetType);
      onResultReady(sample);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample report.');
    } finally {
      setLoadingSample(false);
    }
  };

  const handleSave = async () => {
    if (!activeResult || activeResult.targetType !== targetType) return;
    setSaving(true);
    try {
      await onSaveResult(activeResult);
    } finally {
      setSaving(false);
    }
  };

  const matchingResult = activeResult && activeResult.targetType === targetType ? activeResult : null;
  const completedCount = Object.values(streamPlatforms).filter((item) => item.status !== 'checking').length;
  const progressPct = streamTotal > 0 ? Math.min(100, Math.round((completedCount / streamTotal) * 100)) : 0;

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-1">
            <h1 className="text-xl font-semibold text-slate-100">{cfg.title}</h1>
            <p className="text-sm text-slate-400 max-w-3xl">{cfg.description}</p>
            <div className="text-xs font-mono text-slate-400 pt-1">Sources: {cfg.sourcesSummary}</div>
          </div>

          {targetType !== 'username' && (
            <button
              type="button"
              onClick={handleLoadSample}
              disabled={loading || loadingSample}
              className="self-start inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg bg-purple-950/30 border border-purple-500/40 text-purple-200 hover:bg-purple-950/50 transition-colors whitespace-nowrap shrink-0"
            >
              {loadingSample ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FlaskConical className="w-3.5 h-3.5" />}
              Load Sample Demo
            </button>
          )}
        </div>

        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={cfg.placeholder}
            className="flex-1 h-11 px-4 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-500"
          />
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="h-11 px-5 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
          >
            {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            {loading ? 'Analyzing...' : targetType === 'username' ? 'Search Username' : 'Analyze Target'}
          </button>
        </form>

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span>Quick public examples:</span>
            {cfg.examples.map((ex) => (
              <button
                key={ex}
                type="button"
                onClick={() => {
                  setInput(ex);
                  executeLive(ex);
                }}
                className="px-2.5 py-1 font-mono text-slate-300 bg-[#060913] border border-[#1E2945] hover:border-blue-500/50 rounded-md transition-colors"
              >
                {ex}
              </button>
            ))}
          </div>

          {targetType === 'username' && (
            <div className="flex items-center gap-2 text-xs">
              <span className="text-slate-400">Scan scope:</span>
              <div className="inline-flex items-center p-0.5 bg-[#060913] border border-[#1E2945] rounded-lg">
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => setUsernameScope('standard')}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                    usernameScope === 'standard'
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Priority (~40 sites)
                </button>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => setUsernameScope('expanded')}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                    usernameScope === 'expanded'
                      ? 'bg-purple-600 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Expanded (~95 sites)
                </button>
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="bg-red-950/30 border border-red-500/40 rounded-lg px-4 py-3 flex items-start gap-3 text-xs text-red-200">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}
      </section>

      {loading && targetType === 'username' && (
        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                Live Discovery Scan · <span className="font-mono text-blue-300">@{activeTargetLabel}</span>
              </div>
              <p className="text-xs text-slate-400">
                {engineStatus ||
                  'Querying supported public platforms concurrently via Maigret, Sherlock, and official APIs.'}
              </p>
            </div>
            <div className="text-xs font-mono text-slate-300 tabular-nums">
              {completedCount} / {streamTotal} checked ({progressPct}%)
            </div>
          </div>

          <div className="h-1.5 w-full bg-[#060913] border border-[#1E2945] rounded-full overflow-hidden">
            <div
              className="h-full bg-blue-500 transition-all duration-200"
              style={{ width: `${progressPct}%` }}
            />
          </div>

          {streamOrder.length > 0 ? (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 max-h-[420px] overflow-y-auto pr-1">
              {streamOrder.map((id) => {
                const item = streamPlatforms[id];
                if (!item) return null;

                return (
                  <div
                    key={id}
                    className={`rounded-lg border px-3 py-2.5 flex items-center justify-between gap-2 bg-[#060913] ${
                      item.status === 'found'
                        ? 'border-emerald-500/35'
                        : item.status === 'error'
                        ? 'border-red-500/30'
                        : item.status === 'restricted'
                        ? 'border-amber-500/35'
                        : item.status === 'unverified' || item.status === 'unavailable'
                        ? 'border-amber-500/25'
                        : 'border-[#1E2945]'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <PlatformLogo platformId={item.platformId} className="w-4 h-4 shrink-0" />
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-200 truncate">{item.platform}</div>
                        <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                          {item.status === 'checking'
                            ? 'Probing...'
                            : item.latencyMs !== undefined
                            ? `${item.latencyMs}ms`
                            : 'Complete'}
                        </div>
                      </div>
                    </div>

                    <div className="shrink-0 flex items-center gap-1 text-[11px] font-mono uppercase">
                      {item.status === 'checking' && <Loader2 className="w-3.5 h-3.5 text-blue-400 animate-spin" />}
                      {item.status === 'found' && (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                          <span className="text-emerald-300">Found</span>
                        </>
                      )}
                      {item.status === 'not_found' && (
                        <>
                          <XCircle className="w-3.5 h-3.5 text-slate-500" />
                          <span className="text-slate-400">Absent</span>
                        </>
                      )}
                      {item.status === 'restricted' && (
                        <>
                          <Lock className="w-3.5 h-3.5 text-amber-400" />
                          <span className="text-amber-300">Restricted</span>
                        </>
                      )}
                      {(item.status === 'unverified' || item.status === 'unavailable') && (
                        <>
                          <HelpCircle className="w-3.5 h-3.5 text-amber-400" />
                          <span className="text-amber-300">Unverified</span>
                        </>
                      )}
                      {item.status === 'error' && (
                        <>
                          <AlertCircle className="w-3.5 h-3.5 text-red-400" />
                          <span className="text-red-300">Error</span>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="flex items-center gap-2.5 text-xs text-slate-400 py-2">
              <Loader2 className="w-4 h-4 text-blue-400 animate-spin" />
              <span>Initializing concurrent platform probes...</span>
            </div>
          )}
        </section>
      )}

      {loading && targetType !== 'username' && (
        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-10 flex flex-col items-center justify-center gap-3 text-center">
          <Loader2 className="w-7 h-7 text-blue-400 animate-spin" />
          <div className="text-sm font-medium text-slate-200">Executing Live Public OSINT Queries</div>
          <p className="text-xs text-slate-400 max-w-md">
            Collecting and correlating live responses from public registries and APIs. External timeouts are handled gracefully.
          </p>
        </div>
      )}

      {!loading && matchingResult && (
        <InvestigationReportView
          result={matchingResult}
          isAuthenticated={isAuthenticated}
          isSaved={savedIds.has(matchingResult.id)}
          isSaving={saving}
          onSaveToHistory={handleSave}
          onSignInRequest={onSignInRequest}
        />
      )}

      {!loading && !matchingResult && (
        <div className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-10 text-center space-y-2">
          <div className="text-sm font-medium text-slate-200">Ready for {cfg.title}</div>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            {targetType === 'username'
              ? 'Enter a username handle above to run a live multi-engine Maigret, Sherlock, and official API scan across priority or expanded public platforms.'
              : 'Enter a target above to run a real-time public investigation, or click Load Sample Demo to inspect a labeled demonstration report.'}
          </p>
        </div>
      )}
    </div>
  );
}
