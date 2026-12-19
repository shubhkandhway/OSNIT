import type {
  AiAssistantMessage,
  AiAssistantResponse,
  CorrelationGraphResult,
  CorrelationSeed,
  EntityResolutionCandidate,
  EvidenceItem,
  GeocodedLocationResult,
  GeospatialObservation,
  HistoricalDiffItem,
  HistoricalLookupResult,
  InvestigationCaseRecord,
  InvestigationResult,
  InvestigationTimelineEvent,
  MonitoringAlert,
  QualityAssessment,
  SavedCorrelationRecord,
  SavedInvestigationRecord,
  SourceAdapterStatus,
  TargetType,
  UsernamePlatformResult,
  UsernameSearchScope,
} from '../types/osint';
import { auth } from './firebase';

export interface BackendCapabilities {
  modules: {
    domain: { dns: boolean; rdap: boolean; ssl: boolean; virusTotal: boolean };
    ip: { geolocation: boolean; rdap: boolean; reverseDns: boolean; abuseIpDb: boolean };
    url: { lexical: boolean; httpHeaders: boolean; urlhaus: boolean; virusTotal: boolean };
    email: { syntax: boolean; disposableCheck: boolean; mailPosture: boolean; gravatar: boolean };
    username: { engines?: string[]; scopes?: UsernameSearchScope[]; platforms: string[] };
    correlation?: { graphEngine: boolean; geminiAi: boolean; pdfExport: boolean };
    geo?: { googleMapsClientConfigured: boolean; googleGeocodingConfigured: boolean };
  };
}

export interface UsernameStreamProgress {
  type: 'init' | 'platform_start' | 'platform_result' | 'engine_status';
  totalPlatforms: number;
  platformId?: string;
  platform?: string;
  engine?: string;
  message?: string;
  result?: UsernamePlatformResult;
}

export interface WorkspaceSynthesisPayload {
  generatedAt: string;
  evidence: EvidenceItem[];
  timeline: InvestigationTimelineEvent[];
  geoObservations: GeospatialObservation[];
  resolutionCandidates: EntityResolutionCandidate[];
  qualityAssessment: QualityAssessment;
}

export interface MonitorCheckResponse {
  checkedAt: string;
  target: string;
  targetType: TargetType;
  currentHash: string;
  currentSummary: string;
  currentSnapshotJson: string;
  changed: boolean;
  changes: HistoricalDiffItem[];
  severity: MonitoringAlert['severity'];
  diffSummary: string;
  checkedByUid?: string | null;
}

export function savedRecordToInvestigationResult(
  rec: SavedInvestigationRecord
): InvestigationResult | null {
  const modData = rec.details?.moduleData;
  if (!modData || typeof modData !== 'object') return null;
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
    module: {
      type: rec.targetType,
      data: modData as unknown,
    } as InvestigationResult['module'],
    disclaimer: rec.details.disclaimer || '',
  };
}

export function savedCorrelationToGraphResult(
  rec: SavedCorrelationRecord
): CorrelationGraphResult {
  return {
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
  };
}

async function readJsonResponse<T>(res: Response, fallbackMessage: string): Promise<T> {
  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    if (!res.ok) {
      throw new Error(
        res.status === 404
          ? 'OSINTX backend API is unavailable on this host. Deploy with the Node.js server for live OSINT lookups.'
          : `${fallbackMessage} (HTTP ${res.status}).`
      );
    }
    throw new Error(`${fallbackMessage} (unexpected non-JSON response).`);
  }
  const payload = await res.json();
  if (!res.ok) {
    throw new Error(
      typeof payload?.error === 'string'
        ? payload.error
        : `${fallbackMessage} (HTTP ${res.status}).`
    );
  }
  return payload as T;
}

export async function fetchCapabilities(): Promise<BackendCapabilities> {
  const res = await fetch('/api/capabilities');
  return readJsonResponse<BackendCapabilities>(res, 'Failed to fetch OSINTX backend capabilities.');
}

export async function fetchSourceRegistry(): Promise<{
  generatedAt: string;
  adapters: SourceAdapterStatus[];
}> {
  const res = await fetch('/api/sources');
  return readJsonResponse<{ generatedAt: string; adapters: SourceAdapterStatus[] }>(
    res,
    'Failed to load source registry.'
  );
}

export async function runLiveInvestigation(
  type: TargetType,
  target: string,
  options?: { scope?: UsernameSearchScope; refresh?: boolean }
): Promise<InvestigationResult> {
  const bodyPayload: Record<string, unknown> = { target };
  if (type === 'username' && options) {
    if (options.scope) bodyPayload.scope = options.scope;
    if (options.refresh !== undefined) bodyPayload.refresh = options.refresh;
  }

  const res = await fetch(`/api/investigate/${type}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bodyPayload),
  });

  return readJsonResponse<InvestigationResult>(res, 'Investigation failed.');
}

export function streamUsernameInvestigation(
  target: string,
  callbacks: {
    onProgress: (event: UsernameStreamProgress) => void;
    onComplete: (result: InvestigationResult) => void;
    onError: (message: string) => void;
  },
  options?: { scope?: UsernameSearchScope; refresh?: boolean }
): () => void {
  const params = new URLSearchParams({ target });
  if (options?.scope) params.set('scope', options.scope);
  if (options?.refresh) params.set('refresh', 'true');

  const url = `/api/investigate/username/stream?${params.toString()}`;
  const es = new EventSource(url);
  let settled = false;

  es.addEventListener('progress', (evt) => {
    try {
      const data = JSON.parse((evt as MessageEvent).data) as UsernameStreamProgress;
      callbacks.onProgress(data);
    } catch {
      // ignore malformed progress frame
    }
  });

  es.addEventListener('complete', (evt) => {
    settled = true;
    es.close();
    try {
      const result = JSON.parse((evt as MessageEvent).data) as InvestigationResult;
      callbacks.onComplete(result);
    } catch {
      callbacks.onError('Failed to parse final username investigation payload.');
    }
  });

  es.addEventListener('error', (evt) => {
    if (settled) return;
    settled = true;
    es.close();
    const messageData = (evt as MessageEvent).data;
    if (typeof messageData === 'string' && messageData) {
      try {
        const parsed = JSON.parse(messageData) as { error?: string };
        callbacks.onError(parsed.error || 'Username investigation failed.');
        return;
      } catch {
        // fall through to fallback
      }
    }
    runLiveInvestigation('username', target, options)
      .then(callbacks.onComplete)
      .catch((err) =>
        callbacks.onError(err instanceof Error ? err.message : 'Username investigation failed.')
      );
  });

  return () => {
    if (!settled) {
      settled = true;
      es.close();
    }
  };
}

export async function fetchSampleInvestigation(type: TargetType): Promise<InvestigationResult> {
  const res = await fetch(`/api/investigate/sample/${type}`);
  return readJsonResponse<InvestigationResult>(res, 'Failed to load sample report.');
}

export async function runCorrelationAnalysis(params: {
  objective?: string;
  seeds: CorrelationSeed[];
  existingInvestigations?: InvestigationResult[];
  runAi?: boolean;
}): Promise<CorrelationGraphResult> {
  const res = await fetch('/api/correlation/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<CorrelationGraphResult>(res, 'Correlation failed.');
}

export async function expandCorrelationNode(params: {
  correlationId?: string;
  graph?: CorrelationGraphResult;
  target: string;
  targetType: TargetType;
  runAi?: boolean;
}): Promise<CorrelationGraphResult> {
  const res = await fetch('/api/correlation/expand', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<CorrelationGraphResult>(res, 'Branch expansion failed.');
}

export async function refreshCorrelationAiAnalysis(params: {
  correlationId?: string;
  graph: CorrelationGraphResult;
}): Promise<CorrelationGraphResult> {
  const res = await fetch('/api/correlation/ai-analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<CorrelationGraphResult>(res, 'AI analysis failed.');
}

export async function fetchCorrelationPdfBlob(
  graph: CorrelationGraphResult,
  graphSnapshotDataUrl?: string | null
): Promise<Blob> {
  const res = await fetch('/api/correlation/export/pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      correlationId: graph.id,
      graph,
      graphSnapshotDataUrl: graphSnapshotDataUrl || null,
    }),
  });
  if (!res.ok) {
    let errText = `PDF generation failed (HTTP ${res.status}).`;
    try {
      const payload = await res.json();
      if (typeof payload?.error === 'string') errText = payload.error;
    } catch {
      // ignore non-json error
    }
    throw new Error(errText);
  }
  return res.blob();
}

export async function synthesizeWorkspace(params: {
  investigations: Array<InvestigationResult | SavedInvestigationRecord>;
  graphs: Array<CorrelationGraphResult | SavedCorrelationRecord>;
}): Promise<WorkspaceSynthesisPayload> {
  const res = await fetch('/api/workspace/synthesize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<WorkspaceSynthesisPayload>(res, 'Workspace synthesis failed.');
}

export async function fetchHistoricalIntelligence(params: {
  target: string;
  targetType: 'domain' | 'url';
}): Promise<HistoricalLookupResult> {
  const res = await fetch('/api/historical', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<HistoricalLookupResult>(res, 'Historical lookup failed.');
}

export async function geocodeLocationQuery(query: string): Promise<GeocodedLocationResult> {
  const res = await fetch('/api/geo/geocode', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ query }),
  });
  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    if (res.status === 429) window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
    throw new Error(
      res.status === 404
        ? 'OSINTX backend geocoding endpoint is unavailable on this host.'
        : `Unable to geocode location (HTTP ${res.status}).`
    );
  }
  const payload = await res.json();
  if (res.status === 429 || payload?.error?.status === 'RESOURCE_EXHAUSTED') {
    window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
  }
  if (!res.ok) {
    throw new Error(
      typeof payload?.error === 'string'
        ? payload.error
        : `Unable to geocode location (HTTP ${res.status}).`
    );
  }
  return payload as GeocodedLocationResult;
}

export async function reverseGeocodeCoords(
  latitude: number,
  longitude: number
): Promise<GeocodedLocationResult> {
  const res = await fetch('/api/geo/reverse', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ latitude, longitude }),
  });
  const contentType = res.headers.get('content-type') || '';
  if (!contentType.includes('application/json')) {
    if (res.status === 429) window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
    throw new Error(
      res.status === 404
        ? 'OSINTX backend reverse-geocoding endpoint is unavailable on this host.'
        : `Unable to reverse geocode coordinates (HTTP ${res.status}).`
    );
  }
  const payload = await res.json();
  if (res.status === 429 || payload?.error?.status === 'RESOURCE_EXHAUSTED') {
    window.dispatchEvent(new CustomEvent('gmp-quota-exceeded'));
  }
  if (!res.ok) {
    throw new Error(
      typeof payload?.error === 'string'
        ? payload.error
        : `Unable to reverse geocode coordinates (HTTP ${res.status}).`
    );
  }
  return payload as GeocodedLocationResult;
}

export async function queryAiAssistant(params: {
  question: string;
  history: AiAssistantMessage[];
  caseTitle?: string;
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
}): Promise<AiAssistantResponse> {
  const res = await fetch('/api/ai/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return readJsonResponse<AiAssistantResponse>(res, 'AI assistant request failed.');
}

export async function runProtectedMonitorCheck(params: {
  target: string;
  targetType: TargetType;
  previousHash?: string | null;
  previousSnapshotJson?: string | null;
}): Promise<MonitorCheckResponse> {
  const currentUser = auth.currentUser;
  if (!currentUser) {
    throw new Error('Sign in with Google to run authenticated monitor checks.');
  }
  const idToken = await currentUser.getIdToken();
  const res = await fetch('/api/monitors/check', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(params),
  });
  return readJsonResponse<MonitorCheckResponse>(res, 'Monitor check failed.');
}

export async function fetchCasePdfBlob(params: {
  caseId: string;
  caseTitle: string;
  objective: string;
  status: string;
  priority: string;
  executiveSummary?: string;
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
  graphSnapshotDataUrl?: string | null;
}): Promise<Blob> {
  const res = await fetch('/api/cases/export/pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    let errText = `Case PDF export failed (HTTP ${res.status}).`;
    try {
      const payload = await res.json();
      if (typeof payload?.error === 'string') errText = payload.error;
    } catch {
      // ignore non-json error
    }
    throw new Error(errText);
  }
  return res.blob();
}

export function triggerFileDownload(blobOrText: Blob | string, filename: string, mimeType = 'application/json'): void {
  const blob =
    typeof blobOrText === 'string' ? new Blob([blobOrText], { type: mimeType }) : blobOrText;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
