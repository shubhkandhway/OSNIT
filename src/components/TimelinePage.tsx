import React, { useMemo, useState } from 'react';
import { Clock, Filter, Search } from 'lucide-react';
import type { InvestigationTimelineEvent, TimelineEventKind } from '../types/osint';

interface TimelinePageProps {
  timeline: InvestigationTimelineEvent[];
}

export function TimelinePage({ timeline }: TimelinePageProps) {
  const [kindFilter, setKindFilter] = useState<'all' | TimelineEventKind>('all');
  const [sourceFilter, setSourceFilter] = useState<string>('all');
  const [query, setQuery] = useState('');

  const distinctSources = useMemo(
    () => Array.from(new Set(timeline.map((t) => t.source))).sort(),
    [timeline]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return timeline.filter((evt) => {
      if (kindFilter !== 'all' && evt.eventKind !== kindFilter) return false;
      if (sourceFilter !== 'all' && evt.source !== sourceFilter) return false;
      if (q) {
        return (
          evt.title.toLowerCase().includes(q) ||
          evt.detail.toLowerCase().includes(q) ||
          evt.indicator.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [timeline, kindFilter, sourceFilter, query]);

  const countsByKind = useMemo(() => {
    const map: Record<string, number> = {};
    for (const evt of timeline) {
      map[evt.eventKind] = (map[evt.eventKind] || 0) + 1;
    }
    return map;
  }, [timeline]);

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Chronological Investigation Timeline</h1>
          <p className="text-xs text-slate-400 mt-1">
            Unified chronological sequence combining observed registration/certificate dates, collection runs,
            and corroborated relationship establishments.
          </p>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3">
            <div className="text-slate-400">Total Events</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-slate-100">{timeline.length}</div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3">
            <div className="text-slate-400">Historical / Event Dates</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-blue-400">
              {(countsByKind.event_time || 0) + (countsByKind.first_observed || 0)}
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3">
            <div className="text-slate-400">Collection Executions</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-emerald-400">
              {countsByKind.collected_at || 0}
            </div>
          </div>
          <div className="bg-[#060913] border border-[#1E2945] rounded-lg p-3">
            <div className="text-slate-400">Relationships</div>
            <div className="text-lg font-mono font-semibold tabular-nums text-purple-300">
              {countsByKind.relationship_established || 0}
            </div>
          </div>
        </div>
      </section>

      {/* Filters */}
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-4 flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter timeline events by title, indicator, or detail..."
            className="w-full h-9 pl-9 pr-3 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Filter className="w-3.5 h-3.5 text-slate-400 hidden sm:block" />
          <select
            aria-label="Filter timeline by event kind"
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value as 'all' | TimelineEventKind)}
            className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
          >
            <option value="all">All Event Kinds</option>
            <option value="event_time">Event Timestamp (RDAP/TLS/Account)</option>
            <option value="first_observed">First Observed</option>
            <option value="collected_at">Collected At</option>
            <option value="relationship_established">Relationship Established</option>
            <option value="profile_change">Profile / State Change</option>
          </select>

          <select
            aria-label="Filter timeline by source"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="h-9 px-2.5 bg-[#060913] border border-[#243254] rounded-lg text-xs text-slate-200"
          >
            <option value="all">All Sources</option>
            {distinctSources.map((src) => (
              <option key={src} value={src}>
                {src}
              </option>
            ))}
          </select>
        </div>
      </section>

      {filtered.length === 0 ? (
        <section className="bg-[#0E1528] border border-dashed border-[#1E2945] rounded-xl p-12 text-center space-y-2">
          <Clock className="w-8 h-8 text-slate-500 mx-auto" />
          <div className="text-sm font-medium text-slate-200">No chronological events found</div>
          <p className="text-xs text-slate-400">
            Execute investigations or correlation analyses to plot registration, certificate, and observation dates.
          </p>
        </section>
      ) : (
        <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6">
          <div className="divide-y divide-[#1E2945]">
            {filtered.map((evt) => (
              <div key={evt.id} className="py-4 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-start gap-4">
                <div className="sm:w-48 shrink-0 font-mono text-xs tabular-nums text-slate-300">
                  <div>{new Date(evt.timestamp).toLocaleString()}</div>
                  <div className="text-[11px] text-blue-400 mt-0.5 uppercase">
                    {evt.eventKind.replace(/_/g, ' ')}
                  </div>
                </div>
                <div className="flex-1 min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-sm font-medium text-slate-100">{evt.title}</div>
                    <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                      {evt.source} · {evt.confidenceScore}% conf
                    </span>
                  </div>
                  <div className="font-mono text-xs text-purple-300 break-all">{evt.indicator}</div>
                  <p className="text-xs text-slate-400 leading-relaxed">{evt.detail}</p>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
