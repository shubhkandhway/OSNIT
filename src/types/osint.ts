export type TargetType = 'domain' | 'ip' | 'url' | 'email' | 'username';

export type DataMode = 'live' | 'partial' | 'sample';

export type RiskLevel = 'informational' | 'low' | 'medium' | 'high' | 'critical';

export type SourceStatus = 'live' | 'unavailable' | 'skipped';

export interface SourceReference {
  name: string;
  category: string;
  status: SourceStatus;
  url?: string;
  latencyMs?: number;
  note: string;
  timestamp: string;
}

export interface IntelligenceIndicator {
  id: string;
  title: string;
  severity: RiskLevel;
  category: string;
  description: string;
  evidence: string;
  source: string;
  scoreImpact: number;
}

export interface TimelineEntry {
  step: string;
  status: 'completed' | 'warning' | 'unavailable';
  detail: string;
  timestamp: string;
}

export interface DomainModuleData {
  domain: string;
  dns: {
    a: string[];
    aaaa: string[];
    mx: Array<{ exchange: string; priority: number }>;
    ns: string[];
    txt: string[];
    cname: string[];
    spfRecord: string | null;
    dmarcRecord: string | null;
  };
  rdap: {
    available: boolean;
    registrar: string | null;
    createdDate: string | null;
    updatedDate: string | null;
    expiryDate: string | null;
    ageDays: number | null;
    statuses: string[];
    nameservers: string[];
    handle: string | null;
  };
  ssl: {
    available: boolean;
    subjectCN: string | null;
    issuer: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    protocol: string | null;
    sanCount: number;
    sanSample: string[];
    isSelfSigned: boolean;
    isExpired: boolean;
    error: string | null;
  };
  reputation: {
    virusTotalAvailable: boolean;
    maliciousCount: number | null;
    suspiciousCount: number | null;
    harmlessCount: number | null;
  };
  ctLogs?: {
    available: boolean;
    totalObserved: number;
    uniqueSubdomains: string[];
    recentCertificates: Array<{
      commonName: string;
      issuerName: string;
      notBefore: string | null;
      notAfter: string | null;
    }>;
    note: string | null;
  };
  hostingSummary?: Array<{
    ip: string;
    asn: string | null;
    org: string | null;
    country: string | null;
    city?: string | null;
    latitude?: number | null;
    longitude?: number | null;
    uncertaintyKm?: number | null;
  }>;
}

export interface IpModuleData {
  ip: string;
  version: 4 | 6;
  isPrivateOrReserved: boolean;
  classificationNote: string;
  reverseDns: string[];
  geolocation: {
    available: boolean;
    country: string | null;
    countryCode: string | null;
    region: string | null;
    city: string | null;
    latitude: number | null;
    longitude: number | null;
    timezone: string | null;
    locationPrecision?: 'city' | 'region' | 'country' | 'unknown';
    uncertaintyKm?: number | null;
  };
  network: {
    asn: string | null;
    org: string | null;
    isp: string | null;
    cidr: string | null;
    networkName: string | null;
    abuseContact: string | null;
    isAnycast: boolean | null;
    rdapRegisteredAt?: string | null;
    rdapUpdatedAt?: string | null;
  };
  reputation: {
    abuseIpDbAvailable: boolean;
    abuseConfidenceScore: number | null;
    totalReports: number | null;
    usageType: string | null;
  };
}

export interface UrlModuleData {
  submittedUrl: string;
  finalUrl: string | null;
  protocol: string;
  hostname: string;
  port: string;
  path: string;
  lexicalSignals: {
    usesIpLiteral: boolean;
    usesPunycode: boolean;
    hasAtSymbol: boolean;
    isShortener: boolean;
    subdomainDepth: number;
    urlLength: number;
    suspiciousPort: boolean;
  };
  httpInspection: {
    reachable: boolean;
    statusCode: number | null;
    redirectCount: number;
    redirectChain: string[];
    serverHeader: string | null;
    contentType: string | null;
    contentSha256?: string | null;
    pageTitle?: string | null;
    metaDescription?: string | null;
    bytesInspected?: number | null;
    securityHeaders: {
      strictTransportSecurity: boolean;
      contentSecurityPolicy: boolean;
      xFrameOptions: boolean;
      xContentTypeOptions: boolean;
    };
    error: string | null;
  };
  threatIntel: {
    urlhausStatus: 'listed' | 'clean' | 'unavailable';
    urlhausThreat: string | null;
    urlhausTags: string[];
    urlhausReference: string | null;
    virusTotalAvailable: boolean;
    vtMalicious: number | null;
    vtSuspicious: number | null;
  };
  hostSslValid: boolean | null;
  waybackLookupUrl?: string | null;
}

export interface EmailModuleData {
  email: string;
  localPart: string;
  domain: string;
  syntaxValid: boolean;
  isRoleAccount: boolean;
  isFreeProvider: boolean;
  isDisposable: boolean;
  disposableSource: string | null;
  mailPosture: {
    hasMx: boolean;
    mxRecords: Array<{ exchange: string; priority: number }>;
    mailProviderGuess: string | null;
    hasSpf: boolean;
    spfPolicy: string | null;
    hasDmarc: boolean;
    dmarcPolicy: string | null;
    domainResolves: boolean;
  };
  publicGravatar: {
    checked: boolean;
    exists: boolean | null;
    sha256Hash: string;
  };
  ownershipVsValidityNote?: string;
  domainPostureSummary?: string;
}

export type UsernamePlatformStatus =
  | 'found'
  | 'not_found'
  | 'unverified'
  | 'restricted'
  | 'error'
  | 'unavailable';

export type UsernameSearchScope = 'standard' | 'expanded';

export interface PublicProfileData {
  display_name: string | null;
  username: string | null;
  profile_url: string;
  bio: string | null;
  avatar_url: string | null;
  website_links: string[];
  location: string | null;
  created_at: string | null;
  metadata: Array<{ label: string; value: string }>;
  unavailable_fields: string[];
}

export interface UsernamePlatformResult {
  platformId: string;
  platform: string;
  category: string;
  searchedUsername: string;
  username?: string;
  profileUrl: string;
  profile_url?: string;
  status: UsernamePlatformStatus;
  httpStatus: number | null;
  method:
    | 'official_api'
    | 'oembed'
    | 'public_profile_html'
    | 'public_embed'
    | 'maigret'
    | 'sherlock'
    | 'maigret+official_api'
    | 'maigret+sherlock';
  verification_method?: string;
  provider?: 'maigret' | 'sherlock' | 'official_api' | 'hybrid';
  displayName: string | null;
  bio: string | null;
  avatarUrl?: string | null;
  extractedLinks: string[];
  publicMetrics: string | null;
  createdAt: string | null;
  public_profile_data?: PublicProfileData;
  checkedAt: string;
  checked_at?: string;
  latencyMs: number;
  attempts: number;
  evidence: string;
  note: string;
  error_message?: string | null;
}

export interface UsernameModuleData {
  username: string;
  normalizedUsername: string;
  search_scope?: UsernameSearchScope;
  providers_used?: string[];
  totalChecked: number;
  total_checked?: number;
  foundCount: number;
  verified_matches?: number;
  notFoundCount: number;
  unverifiedCount: number;
  unverified_matches?: number;
  restrictedCount?: number;
  restricted_count?: number;
  errorCount: number;
  failed_checks?: number;
  unavailableCount: number;
  cached?: boolean;
  duration_ms?: number;
  platforms: UsernamePlatformResult[];
}

export type ModulePayload =
  | { type: 'domain'; data: DomainModuleData }
  | { type: 'ip'; data: IpModuleData }
  | { type: 'url'; data: UrlModuleData }
  | { type: 'email'; data: EmailModuleData }
  | { type: 'username'; data: UsernameModuleData };

export interface InvestigationResult {
  id: string;
  target: string;
  normalizedTarget: string;
  targetType: TargetType;
  executedAt: string;
  dataMode: DataMode;
  riskLevel: RiskLevel;
  riskScore: number;
  confidenceScore: number;
  summary: string;
  indicators: IntelligenceIndicator[];
  sources: SourceReference[];
  timeline: TimelineEntry[];
  module: ModulePayload;
  disclaimer: string;
}

export interface SavedInvestigationRecord {
  id: string;
  ownerId: string;
  target: string;
  targetType: TargetType;
  dataMode: DataMode;
  riskLevel: RiskLevel;
  riskScore: number;
  confidenceScore: number;
  summary: string;
  indicatorLabels: string[];
  sourceNames: string[];
  details: {
    normalizedTarget: string;
    moduleData?: Record<string, unknown>;
    indicators?: IntelligenceIndicator[];
    sources?: SourceReference[];
    timeline?: TimelineEntry[];
    disclaimer: string;
  };
  createdAt: string;
  updatedAt: string;
}

export interface InvestigationNoteRecord {
  id: string;
  investigationId: string;
  ownerId: string;
  content: string;
  classification: 'observation' | 'verification' | 'escalation' | 'false_positive';
  createdAt: string;
  updatedAt: string;
}

export type CorrelationNodeType =
  | 'identity'
  | 'username'
  | 'email'
  | 'domain'
  | 'ip'
  | 'url'
  | 'social_profile'
  | 'organisation'
  | 'infrastructure';

export type CorrelationVerificationStatus = 'verified' | 'corroborated' | 'unconfirmed';
export type CorrelationConfidenceLevel = 'low' | 'moderate' | 'high';

export type CorrelationRelationshipType =
  | 'resolves_to'
  | 'reverse_dns_ptr'
  | 'uses_nameserver'
  | 'routes_mail_via'
  | 'secured_by_tls'
  | 'shares_tls_san'
  | 'registered_with'
  | 'allocated_to_asn'
  | 'hosted_on_domain'
  | 'redirects_to'
  | 'uses_email_domain'
  | 'has_public_gravatar'
  | 'shares_local_part'
  | 'found_on_platform'
  | 'links_to_url'
  | 'candidate_handle_match'
  | 'corroborated_identity_link'
  | 'shares_ip'
  | 'shares_nameserver'
  | 'shares_mx'
  | 'shares_asn';

export interface CorrelationNode {
  id: string;
  type: CorrelationNodeType;
  label: string;
  normalizedValue: string;
  verificationStatus: CorrelationVerificationStatus;
  confirmed: boolean;
  expandable: boolean;
  expandTargetType?: TargetType;
  expandQuery?: string;
  expanded: boolean;
  sourceCount: number;
  sources: string[];
  confidenceScore: number;
  riskLevel: RiskLevel;
  metadata: Record<string, string | number | boolean | null>;
  attributes: Array<{ key: string; value: string }>;
  externalUrl?: string;
  firstSeenAt: string;
}

export interface CorrelationEdge {
  id: string;
  source: string;
  target: string;
  relationshipType: CorrelationRelationshipType;
  label: string;
  evidence: string;
  dataSource: string;
  explanation: string;
  confidenceScore: number;
  confidenceLevel: CorrelationConfidenceLevel;
  verificationStatus: CorrelationVerificationStatus;
  confidenceFactors: {
    sourceReliability: number;
    verificationWeight: number;
    evidenceDirectness: number;
    rationale: string;
  };
  timestamp: string;
}

export interface CorrelationSeed {
  target: string;
  targetType: TargetType;
}

export interface CorrelationConflict {
  id: string;
  title: string;
  description: string;
  involvedNodeIds: string[];
  evidence: string;
}

export interface GeminiCorrelationAnalysis {
  status: 'available' | 'unavailable' | 'error';
  model: string | null;
  generatedAt: string | null;
  error: string | null;
  executiveSummary: string;
  keyFindings: Array<{
    title: string;
    detail: string;
    confidence: string;
    supportingSources: string[];
  }>;
  relationshipAnalysis: Array<{
    connection: string;
    significance: string;
    confidenceAssessment: string;
    limitations: string;
  }>;
  suspiciousPatterns: Array<{
    indicator: string;
    severity: string;
    evidence: string;
    caveat: string;
  }>;
  missingInformation: string[];
  conflictingEvidence: string[];
  recommendations: string[];
}

export interface CorrelationMetrics {
  totalNodes: number;
  totalEdges: number;
  verifiedEdges: number;
  corroboratedEdges: number;
  unconfirmedEdges: number;
  correlationConfidenceScore: number;
  networkRiskScore: number;
  networkRiskLevel: RiskLevel;
}

export interface CorrelationGraphResult {
  id: string;
  objective: string;
  createdAt: string;
  updatedAt: string;
  seeds: CorrelationSeed[];
  investigations: InvestigationResult[];
  nodes: CorrelationNode[];
  edges: CorrelationEdge[];
  indicators: IntelligenceIndicator[];
  sources: SourceReference[];
  conflicts: CorrelationConflict[];
  missingInformation: string[];
  limitations: string[];
  metrics: CorrelationMetrics;
  conclusion: string;
  aiAnalysis: GeminiCorrelationAnalysis;
  disclaimer: string;
}

export interface SavedCorrelationRecord {
  id: string;
  ownerId: string;
  objective: string;
  seedTargets: string[];
  totalNodes: number;
  totalEdges: number;
  correlationConfidenceScore: number;
  networkRiskScore: number;
  networkRiskLevel: RiskLevel;
  executiveSummary: string;
  details: {
    seeds: CorrelationSeed[];
    nodes: CorrelationNode[];
    edges: CorrelationEdge[];
    indicators: IntelligenceIndicator[];
    sources: SourceReference[];
    conflicts: CorrelationConflict[];
    missingInformation: string[];
    limitations: string[];
    metrics: CorrelationMetrics;
    conclusion: string;
    aiAnalysis: GeminiCorrelationAnalysis;
    disclaimer: string;
  };
  createdAt: string;
  updatedAt: string;
}

export type SourceReliabilityTier = 'authoritative' | 'official_api' | 'community_feed' | 'public_html' | 'derived';

export type EvidenceVerificationStatus = 'verified' | 'corroborated' | 'unverified' | 'rejected_false_positive';

export interface EvidenceItem {
  id: string;
  investigationId?: string;
  indicator: string;
  indicatorType: TargetType | 'certificate' | 'dns' | 'profile' | 'relationship' | 'historical';
  source: string;
  sourceUrl?: string | null;
  category: string;
  reliability: SourceReliabilityTier;
  verificationStatus: EvidenceVerificationStatus;
  confidenceScore: number;
  collectedAt: string;
  observedEventAt?: string | null;
  summary: string;
  rawExcerpt: string;
  contentHash: string;
  analystNote?: string;
}

export type EntityResolutionStatus =
  | 'confirmed'
  | 'strong_candidate'
  | 'possible'
  | 'insufficient'
  | 'rejected';

export interface EntityResolutionCandidate {
  id: string;
  leftEntityLabel: string;
  leftEntityType: CorrelationNodeType | TargetType;
  rightEntityLabel: string;
  rightEntityType: CorrelationNodeType | TargetType;
  matchType: 'exact_identifier' | 'normalized_handle' | 'profile_backlink' | 'shared_infrastructure' | 'similarity_review';
  status: EntityResolutionStatus;
  recommendedStatus: EntityResolutionStatus;
  confidenceScore: number;
  supportingEvidenceIds: string[];
  supportingEvidenceSummary: string;
  conflictingSignals: string[];
  rationale: string;
  analystNote?: string;
  reviewedAt?: string;
}

export type TimelineEventKind =
  | 'event_time'
  | 'first_observed'
  | 'collected_at'
  | 'profile_change'
  | 'relationship_established';

export interface InvestigationTimelineEvent {
  id: string;
  timestamp: string;
  eventKind: TimelineEventKind;
  title: string;
  detail: string;
  indicator: string;
  indicatorType: string;
  source: string;
  confidenceScore: number;
}

export type QualityWarningType =
  | 'duplicate_target'
  | 'conflicting_observation'
  | 'unverified_match'
  | 'stale_observation'
  | 'missing_source'
  | 'unsupported_attribution';

export interface QualityWarning {
  id: string;
  type: QualityWarningType;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  description: string;
  affectedTarget: string;
  recommendation: string;
}

export interface QualityAssessment {
  generatedAt: string;
  overallHealthScore: number;
  duplicateCount: number;
  conflictCount: number;
  staleCount: number;
  unverifiedCount: number;
  missingSourceCount: number;
  warnings: QualityWarning[];
}

export interface GeospatialObservation {
  id: string;
  label: string;
  kind: 'ip_geolocation' | 'self_reported_location' | 'infrastructure_host' | 'geocoded_lookup';
  latitude: number;
  longitude: number;
  uncertaintyKm: number;
  precisionLabel: string;
  country: string | null;
  region: string | null;
  city: string | null;
  asnOrContext: string | null;
  source: string;
  collectedAt: string;
  disclaimer: string;
}

export interface GeocodedLocationResult {
  query: string;
  formattedAddress: string;
  latitude: number;
  longitude: number;
  placeId: string | null;
  locationType: string;
  uncertaintyKm: number;
  precisionLabel: string;
  country: string | null;
  region: string | null;
  city: string | null;
  postalCode: string | null;
  types: string[];
  viewport: {
    northeast: { lat: number; lng: number };
    southwest: { lat: number; lng: number };
  } | null;
  googleMapsUrl: string;
  source: string;
  queriedAt: string;
}

export interface HistoricalWaybackSnapshot {
  timestamp: string;
  isoDate: string;
  originalUrl: string;
  archiveUrl: string;
  statusCode: string;
  digest: string;
  mimeType: string;
}

export interface HistoricalCertRecord {
  id: string;
  commonName: string;
  issuerName: string;
  entryTimestamp: string | null;
  notBefore: string | null;
  notAfter: string | null;
}

export interface HistoricalDiffItem {
  field: string;
  previousValue: string;
  currentValue: string;
  changeType: 'added' | 'removed' | 'modified' | 'unchanged';
}

export interface HistoricalLookupResult {
  target: string;
  targetType: 'domain' | 'url';
  queriedAt: string;
  waybackStatus: 'available' | 'no_snapshots' | 'unavailable';
  waybackNote: string;
  waybackSnapshots: HistoricalWaybackSnapshot[];
  ctStatus: 'available' | 'no_records' | 'unavailable' | 'skipped';
  ctNote: string;
  ctCertificates: HistoricalCertRecord[];
  snapshotDiffs: HistoricalDiffItem[];
  limitations: string[];
}

export interface SourceAdapterStatus {
  id: string;
  name: string;
  category: string;
  availability: 'online' | 'degraded' | 'requires_key' | 'unavailable';
  reliabilityScore: number;
  authRequired: boolean;
  configured: boolean;
  rateLimitNote: string;
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  avgLatencyMs: number;
  lastCheckedAt: string | null;
  lastError: string | null;
  recentErrors: Array<{ timestamp: string; message: string }>;
}

export interface MonitoringWatch {
  id: string;
  ownerId: string;
  caseId: string | null;
  target: string;
  targetType: TargetType;
  intervalMinutes: number;
  status: 'active' | 'paused';
  lastCheckedAt: string | null;
  lastContentHash: string | null;
  lastSummary: string | null;
  lastSnapshotJson: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MonitoringAlert {
  id: string;
  watchId: string;
  ownerId: string;
  target: string;
  targetType: TargetType;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  diffSummary: string;
  previousHash: string | null;
  currentHash: string;
  changes: HistoricalDiffItem[];
  acknowledged: boolean;
  detectedAt: string;
}

export interface AiAssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  createdAt: string;
  structured?: AiAssistantResponse;
}

export interface AiAssistantResponse {
  status: 'available' | 'unavailable' | 'error';
  model: string | null;
  error: string | null;
  answerSummary: string;
  keyFindings: Array<{
    claim: string;
    evidenceIds: string[];
    confidence: string;
  }>;
  relationshipExplanations: string[];
  uncertaintyAndAlternatives: string[];
  recommendedNextChecks: string[];
  confidenceVsRiskNote: string;
}

export type CaseStatus = 'open' | 'in_review' | 'closed' | 'archived';

export interface InvestigationCaseRecord {
  id: string;
  ownerId: string;
  title: string;
  objective: string;
  status: CaseStatus;
  priority: 'low' | 'medium' | 'high' | 'critical';
  tags: string[];
  targetSummaries: string[];
  investigationIds: string[];
  correlationIds: string[];
  evidenceCount: number;
  riskScore: number;
  confidenceScore: number;
  createdAt: string;
  updatedAt: string;
}

export interface CaseAuditEntry {
  id: string;
  caseId: string;
  ownerId: string;
  action: string;
  detail: string;
  actorEmail: string;
  createdAt: string;
}

export interface AnalystSettings {
  defaultUsernameScope: UsernameSearchScope;
  defaultMonitorIntervalMinutes: number;
  retentionDays: number;
  strictEvidenceConfirmation: boolean;
}

