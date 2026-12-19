import React from 'react';
import type { RiskLevel, SavedInvestigationRecord, TargetType } from '../types/osint';

export function RiskScoreGauge({ score, level }: { score: number; level: RiskLevel }) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const strokeColor =
    level === 'critical' || level === 'high'
      ? '#EF4444'
      : level === 'medium'
      ? '#F59E0B'
      : level === 'low'
      ? '#3B82F6'
      : '#10B981';

  return (
    <div className="relative w-24 h-24 shrink-0 flex items-center justify-center">
      <svg className="w-24 h-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke="#1E2945"
          strokeWidth="7"
        />
        <circle
          cx="48"
          cy="48"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="7"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-xl font-semibold font-mono tabular-nums text-slate-100">{clamped}</span>
        <span className="text-[11px] text-slate-400">of 100</span>
      </div>
    </div>
  );
}

const MODULE_META: Array<{ key: TargetType; label: string; color: string }> = [
  { key: 'domain', label: 'Domain', color: '#3B82F6' },
  { key: 'ip', label: 'IP Address', color: '#8B5CF6' },
  { key: 'url', label: 'URL Scanner', color: '#06B6D4' },
  { key: 'email', label: 'Email', color: '#10B981' },
  { key: 'username', label: 'Username', color: '#A855F7' },
];

export function ModuleBreakdownChart({ records }: { records: Array<{ targetType: TargetType }> }) {
  const counts = MODULE_META.map((m) => ({
    ...m,
    count: records.filter((r) => r.targetType === m.key).length,
  }));
  const max = Math.max(1, ...counts.map((c) => c.count));

  return (
    <div className="space-y-3">
      {counts.map((item) => {
        const pct = Math.round((item.count / max) * 100);
        return (
          <div key={item.key} className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-300 font-medium">{item.label}</span>
              <span className="font-mono tabular-nums text-slate-400">{item.count}</span>
            </div>
            <div className="h-2 w-full bg-[#060913] rounded-sm overflow-hidden border border-[#1E2945]">
              <div
                className="h-full transition-all duration-300"
                style={{ width: `${item.count === 0 ? 0 : Math.max(4, pct)}%`, backgroundColor: item.color }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

const RISK_META: Array<{ key: RiskLevel; label: string; color: string }> = [
  { key: 'critical', label: 'Critical', color: '#EF4444' },
  { key: 'high', label: 'High', color: '#F97316' },
  { key: 'medium', label: 'Medium', color: '#F59E0B' },
  { key: 'low', label: 'Low', color: '#3B82F6' },
  { key: 'informational', label: 'Informational', color: '#10B981' },
];

export function RiskDistributionChart({ records }: { records: Array<{ riskLevel: RiskLevel }> }) {
  const total = records.length;
  const counts = RISK_META.map((r) => ({
    ...r,
    count: records.filter((rec) => rec.riskLevel === r.key).length,
  }));

  if (total === 0) {
    return (
      <div className="h-36 flex items-center justify-center text-xs text-slate-400 border border-dashed border-[#1E2945] rounded-lg">
        Run an investigation to populate risk distribution metrics.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="h-3 w-full bg-[#060913] rounded-sm overflow-hidden flex border border-[#1E2945]">
        {counts.map((item) => {
          if (item.count === 0) return null;
          const widthPct = (item.count / total) * 100;
          return (
            <div
              key={item.key}
              title={`${item.label}: ${item.count}`}
              style={{ width: `${widthPct}%`, backgroundColor: item.color }}
            />
          );
        })}
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-1">
        {counts.map((item) => (
          <div key={item.key} className="space-y-1">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span className="w-2.5 h-2.5 rounded-xs shrink-0" style={{ backgroundColor: item.color }} />
              <span className="truncate">{item.label}</span>
            </div>
            <div className="text-base font-semibold font-mono tabular-nums text-slate-100">
              {item.count}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function ConfidenceTrendBars({ records }: { records: SavedInvestigationRecord[] }) {
  const recent = records.slice(0, 10).reverse();

  if (recent.length === 0) {
    return (
      <div className="h-36 flex items-center justify-center text-xs text-slate-400 border border-dashed border-[#1E2945] rounded-lg">
        No saved history yet.
      </div>
    );
  }

  return (
    <div className="space-y-2">
      <div className="h-32 flex items-end gap-2 pt-2">
        {recent.map((rec) => {
          const h = Math.max(12, rec.confidenceScore);
          const barColor =
            rec.dataMode === 'sample'
              ? '#8B5CF6'
              : rec.dataMode === 'partial'
              ? '#F59E0B'
              : '#3B82F6';
          return (
            <div key={rec.id} className="flex-1 flex flex-col items-center gap-1.5 min-w-0">
              <span className="text-[10px] font-mono tabular-nums text-slate-400">{rec.confidenceScore}%</span>
              <div className="w-full h-24 bg-[#060913] border border-[#1E2945] rounded-xs flex items-end overflow-hidden">
                <div
                  className="w-full transition-all duration-300"
                  style={{ height: `${h}%`, backgroundColor: barColor }}
                  title={`${rec.target} (${rec.dataMode}): ${rec.confidenceScore}% confidence`}
                />
              </div>
              <span className="text-[10px] font-mono text-slate-500 truncate w-full text-center">
                {rec.targetType.toUpperCase()}
              </span>
            </div>
          );
        })}
      </div>
      <div className="flex items-center gap-4 text-[11px] text-slate-400 pt-1">
        <span>Blue: Live</span>
        <span aria-hidden="true">·</span>
        <span>Amber: Partial</span>
        <span aria-hidden="true">·</span>
        <span>Purple: Sample</span>
      </div>
    </div>
  );
}
