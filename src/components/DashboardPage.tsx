import React, { useState } from 'react';
import {
  ArrowRight,
  Download,
  FileSearch,
  GitBranch,
  Globe,
  Link2,
  Mail,
  Network,
  Search,
  ShieldCheck,
  UserSearch,
} from 'lucide-react';
import type { BackendCapabilities } from '../lib/osintApi';
import { exportInvestigationPdf } from '../lib/pdfExport';
import type { InvestigationResult, SavedInvestigationRecord, TargetType } from '../types/osint';
import { ConfidenceTrendBars, ModuleBreakdownChart, RiskDistributionChart } from './Charts';

interface DashboardPageProps {
  capabilities: BackendCapabilities | null;
  savedRecords: SavedInvestigationRecord[];
  sessionResults: InvestigationResult[];
  evidenceCount: number;
  qualityScore: number;
  casesCount: number;
  monitorsCount: number;
  isAuthenticated: boolean;
  onQuickInvestigate: (type: TargetType, target: string) => void;
  onNavigateModule: (type: TargetType) => void;
  onNavigateWorkspace: (
    page: 'new_investigation' | 'correlation' | 'evidence' | 'timeline' | 'geospatial' | 'ai_assistant' | 'cases'
  ) => void;
  onOpenCorrelation: () => void;
  onOpenReport: (recordId: string) => void;
  onSignIn: () => void;
}

function detectTargetType(input: string): TargetType {
  const val = input.trim();
  if (/^https?:\/\//i.test(val)) return 'url';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val)) return 'email';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(val) || val.includes(':')) return 'ip';
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(val) && !val.startsWith('.')) return 'domain';
  return 'username';
}

export function DashboardPage({
  capabilities,
  savedRecords,
  sessionResults,
  evidenceCount,
  qualityScore,
  casesCount,
  monitorsCount,
  isAuthenticated,
  onQuickInvestigate,
  onNavigateModule,
  onNavigateWorkspace,
  onOpenCorrelation,
  onOpenReport,
  onSignIn,
}: DashboardPageProps) {
  const [quickTarget, setQuickTarget] = useState('');
  const [selectedType, setSelectedType] = useState<TargetType | 'auto'>('auto');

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

  const highRiskCount = combinedRecords.filter(
    (r) => r.riskLevel === 'high' || r.riskLevel === 'critical'
  ).length;

  const avgConfidence =
    combinedRecords.length > 0
      ? Math.round(combinedRecords.reduce((acc, r) => acc + r.confidenceScore, 0) / combinedRecords.length)
      : 0;

  const liveCount = combinedRecords.filter((r) => r.dataMode === 'live').length;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = quickTarget.trim();
    if (!trimmed) return;
    const resolvedType = selectedType === 'auto' ? detectTargetType(trimmed) : selectedType;
    onQuickInvestigate(resolvedType, trimmed);
  };

  const modules: Array<{
    type: TargetType;
    title: string;
    subtitle: string;
    example: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    {
      type: 'domain',
      title: 'Domain Intelligence',
      subtitle: 'DNS, SPF/DMARC, RDAP/WHOIS & TLS certificates',
      example: 'cloudflare.com',
      icon: Globe,
    },
    {
      type: 'ip',
      title: 'IP Intelligence',
      subtitle: 'Geolocation, ASN, RDAP netblock & PTR lookup',
      example: '1.1.1.1',
      icon: Network,
    },
    {
      type: 'url',
      title: 'URL Scanner',
      subtitle: 'Lexical signals, redirect trace & OpenPhish feed',
      example: 'https://example.com',
      icon: Link2,
    },
    {
      type: 'email',
      title: 'Email Analysis',
      subtitle: 'Syntax, disposable check, MX & DMARC posture',
      example: 'security@github.com',
      icon: Mail,
    },
    {
      type: 'username',
      title: 'Username Search',
      subtitle: 'Permitted public developer & forum API sweep',
      example: 'octocat',
      icon: UserSearch,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Unified Investigation Launcher */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h1 className="text-xl sm:text-2xl font-semibold text-slate-100 tracking-tight text-balance">
              Public Open Source Intelligence Console
            </h1>
            <p className="text-sm text-slate-400 mt-1">
              Investigate domains, IP addresses, URLs, email posture, and public handles using verified public telemetry.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 self-start md:self-auto">
            <button
              type="button"
              onClick={onOpenCorrelation}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600/20 border border-blue-500/40 text-blue-200 hover:bg-blue-600/30 transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0"
            >
              <GitBranch className="w-3.5 h-3.5" />
              Correlation Graph
            </button>
            {!isAuthenticated && (
              <button
                type="button"
                onClick={onSignIn}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-purple-600/20 border border-purple-500/40 text-purple-200 hover:bg-purple-600/30 transition-colors whitespace-nowrap shrink-0"
              >
                Sign in with Google to Sync History
              </button>
            )}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={quickTarget}
              onChange={(e) => setQuickTarget(e.target.value)}
              placeholder="Enter domain, IPv4/IPv6, URL, email address, or username..."
              className="w-full h-11 pl-10 pr-4 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-sm font-mono text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <select
            aria-label="Target investigation module"
            value={selectedType}
            onChange={(e) => setSelectedType(e.target.value as TargetType | 'auto')}
            className="h-11 px-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs font-medium text-slate-200"
          >
            <option value="auto">Auto-detect Target</option>
            <option value="domain">Domain Intelligence</option>
            <option value="ip">IP Intelligence</option>
            <option value="url">URL Scanner</option>
            <option value="email">Email Analysis</option>
            <option value="username">Username Search</option>
          </select>

          <button
            type="submit"
            disabled={!quickTarget.trim()}
            className="h-11 px-5 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-sm font-medium rounded-lg transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
          >
            Run Investigation
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>
      </section>

      {/* KPI Summary Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Recorded Investigations</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {combinedRecords.length}
          </div>
          <div className="text-xs text-slate-400">
            {savedRecords.length} saved in Firestore · {sessionResults.length} this session
          </div>
        </div>

        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Live Full-Coverage Scans</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-blue-400">{liveCount}</div>
          <div className="text-xs text-slate-400">
            Average source confidence: <span className="font-mono tabular-nums">{avgConfidence}%</span>
          </div>
        </div>

        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">High / Critical Risk Flags</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {highRiskCount}
          </div>
          <div className="text-xs text-slate-400">Correlated from observed public indicators</div>
        </div>

        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-1">
          <div className="text-xs text-slate-400">Evidence &amp; Quality Health</div>
          <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-400">
            {evidenceCount} EV · {qualityScore}/100
          </div>
          <div className="text-xs text-slate-400">
            {casesCount} case(s) · {monitorsCount} monitor watch(es) · VT:{' '}
            {capabilities?.modules.domain.virusTotal ? 'Key' : 'Public'}
          </div>
        </div>
      </section>

      {/* Workspace Operations Bar */}
      <section className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {(
          [
            { id: 'new_investigation', label: 'New / Batch Scan' },
            { id: 'evidence', label: 'Evidence & Resolution' },
            { id: 'timeline', label: 'Timeline Sequence' },
            { id: 'geospatial', label: 'Geospatial Map' },
            { id: 'ai_assistant', label: 'AI Assistant' },
            { id: 'cases', label: 'Cases & Monitoring' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => onNavigateWorkspace(item.id)}
            className="bg-[#0E1528] border border-[#1E2945] hover:border-blue-500/50 rounded-lg px-3.5 py-2.5 text-left text-xs font-medium text-slate-200 flex items-center justify-between gap-2 transition-colors"
          >
            <span className="truncate">{item.label}</span>
            <ArrowRight className="w-3.5 h-3.5 text-blue-400 shrink-0" />
          </button>
        ))}
      </section>

      {/* Module Quick Launch Grid */}
      <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-4">
        {modules.map((mod) => {
          const Icon = mod.icon;
          return (
            <div
              key={mod.type}
              className="bg-[#0E1528] border border-[#1E2945] hover:border-blue-500/50 rounded-xl p-4 flex flex-col justify-between gap-4 transition-colors"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Icon className="w-5 h-5 text-blue-400" />
                  <button
                    type="button"
                    onClick={() => onNavigateModule(mod.type)}
                    className="text-xs text-slate-400 hover:text-slate-200 transition-colors"
                  >
                    Open Module
                  </button>
                </div>
                <h2 className="text-sm font-semibold text-slate-100">{mod.title}</h2>
                <p className="text-xs text-slate-400 leading-relaxed">{mod.subtitle}</p>
              </div>
              <button
                type="button"
                onClick={() => onQuickInvestigate(mod.type, mod.example)}
                className="w-full py-1.5 px-3 text-xs font-mono text-left bg-[#060913] border border-[#1E2945] hover:border-purple-500/50 rounded-md text-slate-300 truncate transition-colors"
              >
                Try: {mod.example}
              </button>
            </div>
          );
        })}
      </section>

      {/* Analytics & Visualisations */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100 border-b border-[#1E2945] pb-3">
            Investigations by Module
          </h3>
          <ModuleBreakdownChart records={combinedRecords} />
        </div>

        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100 border-b border-[#1E2945] pb-3">
            Risk Severity Distribution
          </h3>
          <RiskDistributionChart records={combinedRecords} />
        </div>

        <div className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100 border-b border-[#1E2945] pb-3">
            Recent Source Confidence (%)
          </h3>
          <ConfidenceTrendBars records={combinedRecords} />
        </div>
      </section>

      {/* Recent Investigations Table */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-[#1E2945] flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Recent Investigation History</h3>
            <p className="text-xs text-slate-400">
              Select any record to inspect correlated evidence or download a structured PDF report.
            </p>
          </div>
          <span className="text-xs font-mono tabular-nums text-slate-400">
            {combinedRecords.length} record(s)
          </span>
        </div>

        {combinedRecords.length === 0 ? (
          <div className="p-8 text-center space-y-3">
            <FileSearch className="w-8 h-8 text-slate-500 mx-auto" />
            <div className="text-sm font-medium text-slate-200">No investigations executed yet</div>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              Use the search bar above or select a module to run a live public OSINT lookup or load an explicitly labeled sample demonstration.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#060913] text-slate-400 border-b border-[#1E2945]">
                <tr>
                  <th className="py-3 px-4 font-medium">Target</th>
                  <th className="py-3 px-4 font-medium">Module</th>
                  <th className="py-3 px-4 font-medium">Data Mode</th>
                  <th className="py-3 px-4 font-medium">Risk</th>
                  <th className="py-3 px-4 font-medium text-right">Score</th>
                  <th className="py-3 px-4 font-medium text-right">Confidence</th>
                  <th className="py-3 px-4 font-medium text-right">Executed</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2945]">
                {combinedRecords.slice(0, 10).map((rec) => (
                  <tr key={rec.id} className="hover:bg-[#131C33]/60 transition-colors">
                    <td className="py-3 px-4 font-mono text-slate-100 max-w-[220px] truncate">
                      {rec.target}
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300 uppercase">{rec.targetType}</td>
                    <td className="py-3 px-4 font-mono">
                      <span
                        className={
                          rec.dataMode === 'live'
                            ? 'text-emerald-400'
                            : rec.dataMode === 'partial'
                            ? 'text-amber-400'
                            : 'text-purple-400'
                        }
                      >
                        {rec.dataMode.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono uppercase">
                      <span
                        className={
                          rec.riskLevel === 'critical' || rec.riskLevel === 'high'
                            ? 'text-red-400'
                            : rec.riskLevel === 'medium'
                            ? 'text-amber-400'
                            : rec.riskLevel === 'low'
                            ? 'text-blue-400'
                            : 'text-emerald-400'
                        }
                      >
                        {rec.riskLevel}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                      {rec.riskScore}/100
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-300">
                      {rec.confidenceScore}%
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {new Date(rec.createdAt).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onOpenReport(rec.id)}
                          className="text-blue-400 hover:text-blue-300 font-medium transition-colors"
                        >
                          Inspect
                        </button>
                        <button
                          type="button"
                          onClick={() => exportInvestigationPdf(rec)}
                          title="Download PDF Report"
                          className="text-slate-400 hover:text-slate-100 transition-colors"
                        >
                          <Download className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Responsible Use & Ethical Safeguards */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 flex items-start gap-3.5">
        <ShieldCheck className="w-5 h-5 text-blue-400 shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs text-slate-300 leading-relaxed">
          <div className="font-semibold text-slate-100">Responsible-Use & Privacy Safeguards</div>
          <p className="text-slate-400">
            OSINTX queries strictly public DNS, RDAP/WHOIS, TLS certificate handshakes, public abuse/malware feeds,
            and permitted developer/community APIs. It never accesses private accounts, bypasses authentication,
            performs intrusive port scanning, or searches leaked credential dumps.
          </p>
        </div>
      </section>
    </div>
  );
}
