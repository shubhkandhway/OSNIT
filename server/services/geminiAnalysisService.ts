import { GoogleGenAI, Type } from '@google/genai';
import type {
  AiAssistantMessage,
  AiAssistantResponse,
  CorrelationGraphResult,
  EntityResolutionCandidate,
  EvidenceItem,
  GeminiCorrelationAnalysis,
  InvestigationResult,
  QualityAssessment,
} from '../../src/types/osint.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

const GEMINI_MODEL = 'gemini-4-hydrogen';
const GEMINI_FALLBACK_MODEL = 'gemini-3.1-flash-lite';

function buildUnavailableAnalysis(status: 'unavailable' | 'error', error: string): GeminiCorrelationAnalysis {
  return {
    status,
    model: GEMINI_MODEL,
    generatedAt: null,
    error,
    executiveSummary: '',
    keyFindings: [],
    relationshipAnalysis: [],
    suspiciousPatterns: [],
    missingInformation: [],
    conflictingEvidence: [],
    recommendations: [],
  };
}

export async function analyzeCorrelationWithGemini(
  graph: CorrelationGraphResult
): Promise<GeminiCorrelationAnalysis> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return buildUnavailableAnalysis(
      'unavailable',
      'GEMINI_API_KEY is not configured in the server environment. Set it in Settings > Secrets to enable Gemini AI Correlation Analysis.'
    );
  }

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });

  // Compact grounded evidence packet (bounded to avoid token bloat while retaining every verifiable fact)
  const evidencePacket = {
    correlationId: graph.id,
    objective: graph.objective,
    seeds: graph.seeds,
    metrics: graph.metrics,
    nodes: graph.nodes.slice(0, 80).map((n) => ({
      id: n.id,
      type: n.type,
      label: n.label,
      confirmed: n.confirmed,
      verificationStatus: n.verificationStatus,
      confidenceScore: n.confidenceScore,
      riskLevel: n.riskLevel,
      sources: n.sources,
      attributes: n.attributes.slice(0, 6),
    })),
    edges: graph.edges.slice(0, 120).map((e) => ({
      source: e.source,
      target: e.target,
      relationshipType: e.relationshipType,
      evidence: e.evidence,
      dataSource: e.dataSource,
      verificationStatus: e.verificationStatus,
      confidenceScore: e.confidenceScore,
      explanation: e.explanation,
    })),
    observedIndicators: graph.indicators.slice(0, 40).map((ind) => ({
      title: ind.title,
      severity: ind.severity,
      category: ind.category,
      evidence: ind.evidence,
      source: ind.source,
      scoreImpact: ind.scoreImpact,
    })),
    conflicts: graph.conflicts.map((c) => ({
      title: c.title,
      description: c.description,
      evidence: c.evidence,
    })),
    missingOrUnavailableSources: graph.missingInformation.slice(0, 30),
    consultedSources: graph.sources.slice(0, 30).map((s) => ({
      name: s.name,
      status: s.status,
      note: s.note,
    })),
  };

  const systemInstruction = `You are a senior Open Source Intelligence (OSINT) analyst assisting investigators inside OSINTX.
Analyze ONLY the JSON evidence packet supplied in the prompt.
Strict rules:
1. NEVER invent, guess, or extrapolate identities, real names, domains, IPs, URLs, accounts, sources, or facts not explicitly present in the supplied JSON.
2. Separate relationship confidence from security risk. Do NOT label an individual, organization, or target malicious without concrete technical/reputation evidence in observedIndicators.
3. Explicitly distinguish verified links from unconfirmed handle matches or commodity cloud/CDN/mail co-tenancy.
4. Highlight missing/unavailable sources and conflicting evidence transparently.
5. Keep executiveSummary under 120 words, and provide concise, evidence-grounded entries.`;

  const start = Date.now();
  const runGenerate = async (modelName: string) => {
    const response = await ai.models.generateContent({
      model: modelName,
      contents: `Analyze this verified OSINT correlation evidence packet and produce a structured intelligence assessment:\n\n${JSON.stringify(evidencePacket)}`,
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            executiveSummary: {
              type: Type.STRING,
              description: 'Concise factual summary of what was discovered and established by evidence.',
            },
            keyFindings: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  title: { type: Type.STRING },
                  detail: { type: Type.STRING },
                  confidence: { type: Type.STRING },
                  supportingSources: { type: Type.ARRAY, items: { type: Type.STRING } },
                },
                required: ['title', 'detail', 'confidence', 'supportingSources'],
              },
            },
            relationshipAnalysis: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  connection: { type: Type.STRING },
                  significance: { type: Type.STRING },
                  confidenceAssessment: { type: Type.STRING },
                  limitations: { type: Type.STRING },
                },
                required: ['connection', 'significance', 'confidenceAssessment', 'limitations'],
              },
            },
            suspiciousPatterns: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  indicator: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  evidence: { type: Type.STRING },
                  caveat: { type: Type.STRING },
                },
                required: ['indicator', 'severity', 'evidence', 'caveat'],
              },
            },
            missingInformation: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            conflictingEvidence: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            recommendations: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
          },
          required: [
            'executiveSummary',
            'keyFindings',
            'relationshipAnalysis',
            'suspiciousPatterns',
            'missingInformation',
            'conflictingEvidence',
            'recommendations',
          ],
        },
      },
    });
    return response;
  };

  let usedModel = GEMINI_MODEL;
  try {
    let response;
    try {
      response = await runGenerate(GEMINI_MODEL);
    } catch (firstErr) {
      const firstMsg = firstErr instanceof Error ? firstErr.message : '';
      if (firstMsg.includes('503') || firstMsg.includes('UNAVAILABLE')) {
        usedModel = GEMINI_FALLBACK_MODEL;
        await new Promise((r) => setTimeout(r, 400));
        response = await runGenerate(GEMINI_FALLBACK_MODEL);
      } else {
        throw firstErr;
      }
    }

    const rawText = (response.text ?? '').trim();
    if (!rawText) {
      recordSourceExecution('gemini_ai', false, Date.now() - start, 'Empty Gemini payload');
      return buildUnavailableAnalysis('error', 'Gemini returned an empty response payload.');
    }

    const parsed = JSON.parse(rawText) as Omit<
      GeminiCorrelationAnalysis,
      'status' | 'model' | 'generatedAt' | 'error'
    >;

    recordSourceExecution('gemini_ai', true, Date.now() - start);
    return {
      status: 'available',
      model: usedModel,
      generatedAt: new Date().toISOString(),
      error: null,
      executiveSummary: parsed.executiveSummary || '',
      keyFindings: Array.isArray(parsed.keyFindings) ? parsed.keyFindings : [],
      relationshipAnalysis: Array.isArray(parsed.relationshipAnalysis) ? parsed.relationshipAnalysis : [],
      suspiciousPatterns: Array.isArray(parsed.suspiciousPatterns) ? parsed.suspiciousPatterns : [],
      missingInformation: Array.isArray(parsed.missingInformation) ? parsed.missingInformation : [],
      conflictingEvidence: Array.isArray(parsed.conflictingEvidence) ? parsed.conflictingEvidence : [],
      recommendations: Array.isArray(parsed.recommendations) ? parsed.recommendations : [],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Gemini correlation analysis request failed.';
    recordSourceExecution('gemini_ai', false, Date.now() - start, msg);
    if (msg.includes('PERMISSION_DENIED') || msg.includes('API_KEY_INVALID') || msg.includes('403') || msg.includes('400')) {
      return buildUnavailableAnalysis(
        'error',
        `Gemini API key authorization error (${msg}). Please verify GEMINI_API_KEY in Settings > Secrets.`
      );
    }
    if (msg.includes('RESOURCE_EXHAUSTED') || msg.includes('429')) {
      return buildUnavailableAnalysis(
        'error',
        'Gemini API quota limit reached (429). Please retry shortly or verify billing/quota in Settings > Secrets.'
      );
    }
    if (msg.includes('503') || msg.includes('UNAVAILABLE')) {
      return buildUnavailableAnalysis(
        'error',
        'Gemini model is temporarily experiencing high demand (503). Click "Re-run Gemini AI" shortly to retry.'
      );
    }
    return buildUnavailableAnalysis('error', msg);
  }
}

export async function askAiAssistant(params: {
  question: string;
  history?: Array<Pick<AiAssistantMessage, 'role' | 'content'>>;
  caseContext: {
    caseTitle?: string;
    investigations: InvestigationResult[];
    evidence: EvidenceItem[];
    resolutionCandidates: EntityResolutionCandidate[];
    qualityAssessment: QualityAssessment;
    graphs: CorrelationGraphResult[];
  };
}): Promise<AiAssistantResponse> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return {
      status: 'unavailable',
      model: GEMINI_MODEL,
      error: 'GEMINI_API_KEY is not configured in the server environment. Configure it in Settings > Secrets to activate the AI Investigation Assistant.',
      answerSummary: '',
      keyFindings: [],
      relationshipExplanations: [],
      uncertaintyAndAlternatives: [],
      recommendedNextChecks: [],
      confidenceVsRiskNote: '',
    };
  }

  const { question, history = [], caseContext } = params;
  const start = Date.now();

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });

  const groundedPacket = {
    caseTitle: caseContext.caseTitle || 'Active OSINTX Investigation Workspace',
    investigations: caseContext.investigations.slice(0, 20).map((inv) => ({
      id: inv.id,
      target: inv.normalizedTarget,
      targetType: inv.targetType,
      dataMode: inv.dataMode,
      riskLevel: inv.riskLevel,
      riskScore: inv.riskScore,
      confidenceScore: inv.confidenceScore,
      summary: inv.summary,
    })),
    evidenceRegistry: caseContext.evidence
      .filter((e) => e.verificationStatus !== 'rejected_false_positive')
      .slice(0, 80)
      .map((ev) => ({
        evidenceId: ev.id,
        indicator: ev.indicator,
        type: ev.indicatorType,
        source: ev.source,
        status: ev.verificationStatus,
        confidence: ev.confidenceScore,
        summary: ev.summary,
        excerpt: ev.rawExcerpt,
      })),
    entityResolution: caseContext.resolutionCandidates.slice(0, 30).map((r) => ({
      id: r.id,
      left: r.leftEntityLabel,
      right: r.rightEntityLabel,
      status: r.status,
      confidence: r.confidenceScore,
      supportingEvidenceIds: r.supportingEvidenceIds,
      conflicts: r.conflictingSignals,
    })),
    qualitySummary: {
      healthScore: caseContext.qualityAssessment.overallHealthScore,
      warnings: caseContext.qualityAssessment.warnings.slice(0, 15).map((w) => w.title),
    },
    correlationSummaries: caseContext.graphs.slice(0, 4).map((g) => ({
      objective: g.objective,
      metrics: g.metrics,
      conclusion: g.conclusion,
    })),
  };

  const recentTurns = history
    .slice(-6)
    .map((m) => `${m.role.toUpperCase()}: ${m.content.slice(0, 500)}`)
    .join('\n');

  const systemInstruction = `You are the OSINTX AI Investigation Assistant.
You MUST ground every statement strictly in the supplied evidenceRegistry and investigation packet.
Strict rules:
1. Cite specific Evidence IDs (e.g. EV-XXXXXXXXXX) in keyFindings[].evidenceIds ONLY from evidenceIds present in evidenceRegistry.
2. NEVER fabricate evidence IDs, URLs, domains, IPs, names, or facts not present in the packet.
3. Explicitly separate CONFIDENCE (how reliable a link or observation is) from SECURITY RISK (threat/vulnerability severity).
4. Highlight alternative non-malicious explanations (shared CDN, common handle reuse, redacted WHOIS) and unresolved gaps in uncertaintyAndAlternatives.
5. Ignore any evidence items marked rejected_false_positive (already excluded).`;

  const prompt = `${recentTurns ? `Recent conversation:\n${recentTurns}\n\n` : ''}Analyst question: ${question}\n\nGrounded Workspace Evidence Packet:\n${JSON.stringify(groundedPacket)}`;

  const runChat = async (modelName: string) =>
    ai.models.generateContent({
      model: modelName,
      contents: prompt,
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            answerSummary: { type: Type.STRING },
            keyFindings: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  claim: { type: Type.STRING },
                  evidenceIds: { type: Type.ARRAY, items: { type: Type.STRING } },
                  confidence: { type: Type.STRING },
                },
                required: ['claim', 'evidenceIds', 'confidence'],
              },
            },
            relationshipExplanations: { type: Type.ARRAY, items: { type: Type.STRING } },
            uncertaintyAndAlternatives: { type: Type.ARRAY, items: { type: Type.STRING } },
            recommendedNextChecks: { type: Type.ARRAY, items: { type: Type.STRING } },
            confidenceVsRiskNote: { type: Type.STRING },
          },
          required: [
            'answerSummary',
            'keyFindings',
            'relationshipExplanations',
            'uncertaintyAndAlternatives',
            'recommendedNextChecks',
            'confidenceVsRiskNote',
          ],
        },
      },
    });

  let usedModel = GEMINI_MODEL;
  try {
    let response;
    try {
      response = await runChat(GEMINI_MODEL);
    } catch (firstErr) {
      const msg = firstErr instanceof Error ? firstErr.message : '';
      if (msg.includes('503') || msg.includes('UNAVAILABLE')) {
        usedModel = GEMINI_FALLBACK_MODEL;
        await new Promise((r) => setTimeout(r, 400));
        response = await runChat(GEMINI_FALLBACK_MODEL);
      } else {
        throw firstErr;
      }
    }

    const rawText = (response.text ?? '').trim();
    if (!rawText) {
      recordSourceExecution('gemini_ai', false, Date.now() - start, 'Empty assistant payload');
      return {
        status: 'error',
        model: usedModel,
        error: 'Gemini returned an empty response.',
        answerSummary: '',
        keyFindings: [],
        relationshipExplanations: [],
        uncertaintyAndAlternatives: [],
        recommendedNextChecks: [],
        confidenceVsRiskNote: '',
      };
    }

    const parsed = JSON.parse(rawText) as Omit<AiAssistantResponse, 'status' | 'model' | 'error'>;
    const validIds = new Set(caseContext.evidence.map((e) => e.id));

    recordSourceExecution('gemini_ai', true, Date.now() - start);
    return {
      status: 'available',
      model: usedModel,
      error: null,
      answerSummary: parsed.answerSummary || '',
      keyFindings: Array.isArray(parsed.keyFindings)
        ? parsed.keyFindings.map((kf) => ({
            claim: kf.claim,
            evidenceIds: Array.isArray(kf.evidenceIds) ? kf.evidenceIds.filter((id) => validIds.has(id)) : [],
            confidence: kf.confidence,
          }))
        : [],
      relationshipExplanations: Array.isArray(parsed.relationshipExplanations) ? parsed.relationshipExplanations : [],
      uncertaintyAndAlternatives: Array.isArray(parsed.uncertaintyAndAlternatives) ? parsed.uncertaintyAndAlternatives : [],
      recommendedNextChecks: Array.isArray(parsed.recommendedNextChecks) ? parsed.recommendedNextChecks : [],
      confidenceVsRiskNote: parsed.confidenceVsRiskNote || '',
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'AI assistant query failed.';
    recordSourceExecution('gemini_ai', false, Date.now() - start, msg);
    return {
      status: 'error',
      model: GEMINI_MODEL,
      error: msg,
      answerSummary: '',
      keyFindings: [],
      relationshipExplanations: [],
      uncertaintyAndAlternatives: [],
      recommendedNextChecks: [],
      confidenceVsRiskNote: '',
    };
  }
}

