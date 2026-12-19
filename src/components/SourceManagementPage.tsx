import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  KeyRound,
  RefreshCw,
  Server,
} from 'lucide-react';
import { fetchSourceRegistry } from '../lib/osintApi';
import type { SourceAdapterStatus } from '../types/osint';

export function SourceManagementPage() {
  const [adapters, setAdapters] = useState<SourceAdapterStatus[]>([]);
  const [generatedAt, setGeneratedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSources = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchSourceRegistry();
      setAdapters(data.adapters);
      setGeneratedAt(data.generatedAt);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to query backend source registry.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSources();
  }, []);

  const onlineCount = adapters.filter((a) => a.availability === 'online').length;
  const keyCount = adapters.filter((a) => a.availability === 'requires_key').length;
  const degradedCount = adapters.filter(
    (a) => a.availability === 'degraded' || a.availability === 'unavailable'
  ).length;

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">OSINT Source Adapter Diagnostics</h1>
            <p className="text-xs text-slate-400 mt-1">
              Live server-side registry tracking availability, API key configuration, rate-limit posture, latency, and
              runtime errors across all public OSINT adapters.
            </p>
          </div>
          <button
            type="button"
            onClick={loadSources}
            disabled={loading}
            className="self-start md:self-auto inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg bg-[#131C33] border border-[#2B3B63] hover:border-blue-500 text-slate-100 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-blue-400' : ''}`} />
            Refresh Telemetry
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-slate-400">Registered Adapters</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-slate-100">{adapters.length}</div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-slate-400">Online Public Adapters</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-emerald-400">{onlineCount}</div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-slate-400">Optional Keys Unset</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-purple-300">{keyCount}</div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3.5">
            <div className="text-slate-400">Degraded / Unavailable</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-amber-400">{degradedCount}</div>
          </div>
        </div>

        {generatedAt && (
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            Registry snapshot generated at {new Date(generatedAt).toLocaleString()}
          </div>
        )}
      </section>

      {error && (
        <div className="bg-red-950/30 border border-red-500/40 rounded-xl p-4 text-xs text-red-200">{error}</div>
      )}

      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
        {adapters.length === 0 && !loading ? (
          <div className="p-10 text-center space-y-2">
            <Database className="w-7 h-7 text-slate-500 mx-auto" />
            <div className="text-sm text-slate-200">No source adapters registered</div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                <tr>
                  <th className="py-3 px-4 font-medium">Adapter</th>
                  <th className="py-3 px-4 font-medium">Category</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium">Auth / Env</th>
                  <th className="py-3 px-4 font-medium text-right">Reliability</th>
                  <th className="py-3 px-4 font-medium text-right">Calls (OK/Err)</th>
                  <th className="py-3 px-4 font-medium text-right">Avg Latency</th>
                  <th className="py-3 px-4 font-medium">Rate Limit / Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2945]">
                {adapters.map((a) => (
                  <tr key={a.id} className="hover:bg-[#131C33]/40 transition-colors">
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-100 flex items-center gap-2">
                        <Server className="w-3.5 h-3.5 text-blue-400 shrink-0" />
                        <span>{a.name}</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500 mt-0.5">{a.id}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">{a.category}</td>
                    <td className="py-3 px-4 font-mono">
                      {a.availability === 'online' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          ONLINE
                        </span>
                      ) : a.availability === 'requires_key' ? (
                        <span className="inline-flex items-center gap-1 text-purple-300">
                          <KeyRound className="w-3.5 h-3.5" />
                          REQUIRES KEY
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          {a.availability.toUpperCase()}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300">
                      {a.authRequired ? (a.configured ? 'Configured' : 'Unset on server') : 'Public (No key)'}
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                      {a.reliabilityScore}%
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                      {a.totalCalls} ({a.successCalls}/{a.errorCalls})
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                      {a.avgLatencyMs > 0 ? `${a.avgLatencyMs} ms` : '—'}
                    </td>
                    <td className="py-3 px-4 text-slate-400 max-w-[260px]">
                      <div>{a.rateLimitNote}</div>
                      {a.lastError && (
                        <div className="text-[11px] text-amber-300 mt-0.5 truncate" title={a.lastError}>
                          Last error: {a.lastError}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
