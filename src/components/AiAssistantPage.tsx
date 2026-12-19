import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Loader2,
  Send,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { queryAiAssistant } from '../lib/osintApi';
import type {
  AiAssistantMessage,
  CorrelationGraphResult,
  EvidenceItem,
  InvestigationResult,
} from '../types/osint';

interface AiAssistantPageProps {
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
  evidence: EvidenceItem[];
  activeCaseTitle?: string;
}

const SUGGESTED_PROMPTS = [
  'Summarize the strongest verified findings and cite exact EV-IDs.',
  'Are any attribution or handle links weak, conflicting, or insufficient?',
  'Separate source confidence from observed security risk across current targets.',
  'What safe, public OSINT follow-up checks would reduce remaining blind spots?',
];

export function AiAssistantPage({
  investigations,
  graphs,
  evidence,
  activeCaseTitle,
}: AiAssistantPageProps) {
  const [messages, setMessages] = useState<AiAssistantMessage[]>([]);
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [inspectedEvId, setInspectedEvId] = useState<string | null>(null);

  const evidenceMap = useMemo(
    () => new Map(evidence.map((e) => [e.id, e])),
    [evidence]
  );

  const inspectedEvidence = inspectedEvId ? evidenceMap.get(inspectedEvId) || null : null;

  const handleAsk = async (promptText?: string) => {
    const q = (promptText ?? question).trim();
    if (!q || loading) return;
    setError(null);
    if (!promptText) setQuestion('');

    const userMsg: AiAssistantMessage = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: q,
      createdAt: new Date().toISOString(),
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setLoading(true);

    try {
      const response = await queryAiAssistant({
        question: q,
        history: messages.slice(-6),
        caseTitle: activeCaseTitle,
        investigations,
        graphs,
      });

      const assistantMsg: AiAssistantMessage = {
        id: `a_${Date.now()}`,
        role: 'assistant',
        content: response.answerSummary,
        createdAt: new Date().toISOString(),
        structured: response,
      };
      setMessages([...nextHistory, assistantMsg]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to query Gemini intelligence assistant.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-[#0E1528] border border-[#1E2945] rounded-xl p-6 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Sparkles className="w-5 h-5 text-purple-400" />
            <h1 className="text-xl font-semibold text-slate-100">
              Evidence-Grounded AI Investigation Assistant
            </h1>
          </div>
          <span className="font-mono text-xs tabular-nums text-slate-400">
            Context: {investigations.length} scan(s) · {evidence.length} EV record(s)
          </span>
        </div>
        <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
          Queries Gemini strictly against your current workspace evidence (`EV-...` IDs). Every claim cites supplied
          evidence IDs, explicitly separates confidence from security risk, and highlights gaps or alternative
          explanations without inventing external facts.
        </p>
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Conversation & Input */}
        <section className="xl:col-span-8 bg-[#0E1528] border border-[#1E2945] rounded-xl flex flex-col min-h-[540px]">
          <div className="px-5 py-3.5 border-b border-[#1E2945] flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300">
              {activeCaseTitle ? `Active Case Scope: ${activeCaseTitle}` : 'Active Session Workspace Scope'}
            </span>
            {messages.length > 0 && (
              <button
                type="button"
                onClick={() => setMessages([])}
                className="text-xs text-slate-400 hover:text-slate-200"
              >
                Clear Thread
              </button>
            )}
          </div>

          <div className="flex-1 p-5 space-y-4 overflow-y-auto max-h-[520px]">
            {messages.length === 0 ? (
              <div className="space-y-4 py-6">
                <div className="flex items-center gap-2 text-xs text-slate-300 font-medium">
                  <Bot className="w-4 h-4 text-blue-400" />
                  <span>Ask an analytical question grounded in collected evidence:</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {SUGGESTED_PROMPTS.map((p) => (
                    <button
                      key={p}
                      type="button"
                      onClick={() => handleAsk(p)}
                      disabled={loading}
                      className="text-left p-3 bg-[#060913] border border-[#1E2945] hover:border-blue-500/50 rounded-lg text-xs text-slate-300 leading-relaxed transition-colors"
                    >
                      {p}
                    </button>
                  ))}
                </div>
                {evidence.length === 0 && (
                  <div className="bg-amber-950/25 border border-amber-500/30 rounded-lg p-3 text-xs text-amber-200">
                    Tip: No active investigation evidence is loaded yet. Run any scan first so the assistant has live
                    `EV-...` records to reason over.
                  </div>
                )}
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`rounded-xl p-4 space-y-3 text-xs ${
                    msg.role === 'user'
                      ? 'bg-[#131C33] border border-[#243254] ml-8'
                      : 'bg-[#060913] border border-[#1E2945] mr-4'
                  }`}
                >
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                    <span className={msg.role === 'user' ? 'text-blue-300' : 'text-purple-300'}>
                      {msg.role === 'user' ? 'ANALYST' : `OSINTX ASSISTANT${msg.structured?.model ? ` (${msg.structured.model})` : ''}`}
                    </span>
                    <span className="tabular-nums">{new Date(msg.createdAt).toLocaleTimeString()}</span>
                  </div>

                  {msg.role === 'user' ? (
                    <p className="text-slate-100 leading-relaxed">{msg.content}</p>
                  ) : msg.structured ? (
                    <div className="space-y-3">
                      {msg.structured.status !== 'available' && (
                        <div className="bg-amber-950/25 border border-amber-500/35 rounded-lg p-2.5 flex items-start gap-2 text-amber-200">
                          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                          <span>{msg.structured.error || 'Gemini AI unavailable on server.'}</span>
                        </div>
                      )}

                      <p className="text-slate-200 leading-relaxed text-sm">{msg.structured.answerSummary}</p>

                      {msg.structured.keyFindings.length > 0 && (
                        <div className="space-y-2 pt-2 border-t border-[#1E2945]">
                          <div className="font-semibold text-slate-300 uppercase tracking-wider text-[11px]">
                            Evidence-Backed Findings
                          </div>
                          {msg.structured.keyFindings.map((f, idx) => (
                            <div
                              key={idx}
                              className="bg-[#0E1528] border border-[#1E2945] rounded-lg p-2.5 space-y-1.5"
                            >
                              <div className="flex items-start justify-between gap-2">
                                <span className="text-slate-100 leading-relaxed">{f.claim}</span>
                                <span className="font-mono text-[11px] text-blue-300 shrink-0">
                                  {f.confidence}
                                </span>
                              </div>
                              {f.evidenceIds.length > 0 && (
                                <div className="flex flex-wrap gap-1.5">
                                  {f.evidenceIds.map((evId) => (
                                    <button
                                      key={evId}
                                      type="button"
                                      onClick={() => setInspectedEvId(evId)}
                                      className={`px-2 py-0.5 rounded border font-mono text-[11px] transition-colors ${
                                        inspectedEvId === evId
                                          ? 'bg-blue-600/25 border-blue-500 text-blue-200'
                                          : 'bg-[#060913] border-[#243254] hover:border-blue-500 text-blue-400'
                                      }`}
                                    >
                                      {evId}
                                    </button>
                                  ))}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}

                      {msg.structured.relationshipExplanations.length > 0 && (
                        <div className="space-y-1 pt-2 border-t border-[#1E2945]">
                          <div className="font-semibold text-slate-300 uppercase tracking-wider text-[11px]">
                            Relationship Explanations
                          </div>
                          <ul className="list-disc pl-4 space-y-1 text-slate-300">
                            {msg.structured.relationshipExplanations.map((r, i) => (
                              <li key={i}>{r}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {msg.structured.confidenceVsRiskNote && (
                        <div className="bg-blue-950/20 border border-blue-500/30 rounded-lg p-2.5 text-blue-200">
                          <span className="font-semibold">Confidence vs Risk Distinction:</span>{' '}
                          {msg.structured.confidenceVsRiskNote}
                        </div>
                      )}

                      {msg.structured.uncertaintyAndAlternatives.length > 0 && (
                        <div className="space-y-1 pt-2 border-t border-[#1E2945]">
                          <div className="font-semibold text-amber-300 uppercase tracking-wider text-[11px]">
                            Uncertainty &amp; Alternative Hypotheses
                          </div>
                          <ul className="list-disc pl-4 space-y-1 text-slate-300">
                            {msg.structured.uncertaintyAndAlternatives.map((u, i) => (
                              <li key={i}>{u}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {msg.structured.recommendedNextChecks.length > 0 && (
                        <div className="space-y-1 pt-2 border-t border-[#1E2945]">
                          <div className="font-semibold text-emerald-300 uppercase tracking-wider text-[11px]">
                            Recommended Public Follow-Up Checks
                          </div>
                          <ul className="list-disc pl-4 space-y-1 text-slate-300">
                            {msg.structured.recommendedNextChecks.map((n, i) => (
                              <li key={i}>{n}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  ) : (
                    <p className="text-slate-200">{msg.content}</p>
                  )}
                </div>
              ))
            )}
          </div>

          {error && (
            <div className="mx-5 mb-2 bg-red-950/30 border border-red-500/40 rounded-lg px-3 py-2 text-xs text-red-200">
              {error}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleAsk();
            }}
            className="p-4 border-t border-[#1E2945] flex gap-2.5"
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask about relationships, risks, weak matches, or missing public evidence..."
              className="flex-1 h-10 px-3.5 bg-[#060913] border border-[#243254] focus:border-blue-500 focus:outline-none rounded-lg text-xs text-slate-100 placeholder:text-slate-500"
            />
            <button
              type="submit"
              disabled={!question.trim() || loading}
              className="h-10 px-4 bg-blue-600 hover:bg-blue-500 disabled:opacity-40 text-white text-xs font-medium rounded-lg inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
            >
              {loading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
              {loading ? 'Analyzing...' : 'Ask'}
            </button>
          </form>
        </section>

        {/* Cited Evidence Quick Inspector */}
        <section className="xl:col-span-4 bg-[#0E1528] border border-[#1E2945] rounded-xl p-5 space-y-4 self-start">
          <div className="flex items-center justify-between border-b border-[#1E2945] pb-3">
            <h2 className="text-sm font-semibold text-slate-100">Citation Inspector</h2>
            <span className="font-mono text-xs text-slate-400">
              {inspectedEvId || 'Click any EV-ID'}
            </span>
          </div>

          {inspectedEvidence ? (
            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between font-mono">
                <span className="text-blue-400 font-semibold">{inspectedEvidence.id}</span>
                <span className="text-slate-300 tabular-nums">{inspectedEvidence.confidenceScore}% conf</span>
              </div>
              <div className="font-mono text-slate-100 break-all">{inspectedEvidence.indicator}</div>
              <div className="text-slate-400">
                Source: {inspectedEvidence.source} ({inspectedEvidence.reliability})
              </div>
              <p className="text-slate-300 leading-relaxed">{inspectedEvidence.summary}</p>
              <div className="bg-[#060913] border border-[#1E2945] rounded p-2.5 font-mono text-[11px] text-slate-300 break-words">
                {inspectedEvidence.rawExcerpt}
              </div>
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-emerald-400">
                <CheckCircle2 className="w-3.5 h-3.5" />
                SHA-256: {inspectedEvidence.contentHash.slice(0, 24)}...
              </div>
            </div>
          ) : inspectedEvId ? (
            <div className="flex items-start gap-2 text-xs text-amber-200 bg-amber-950/25 border border-amber-500/30 rounded-lg p-3">
              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              <span>Evidence ID {inspectedEvId} is not present in the currently synthesized bundle.</span>
            </div>
          ) : (
            <p className="text-xs text-slate-400 leading-relaxed">
              Click any `[EV-...]` citation returned by the AI Assistant to inspect its underlying raw public excerpt,
              source tier, and SHA-256 digest.
            </p>
          )}
        </section>
      </div>
    </div>
  );
}
