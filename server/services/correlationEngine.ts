import crypto from 'node:crypto';
import type {
  CorrelationConfidenceLevel,
  CorrelationConflict,
  CorrelationEdge,
  CorrelationGraphResult,
  CorrelationMetrics,
  CorrelationNode,
  CorrelationNodeType,
  CorrelationRelationshipType,
  CorrelationSeed,
  CorrelationVerificationStatus,
  IntelligenceIndicator,
  InvestigationResult,
  RiskLevel,
  SourceReference,
  TargetType,
} from '../../src/types/osint.ts';
import {
  DomainSchema,
  EmailSchema,
  IpSchema,
  UrlSchema,
  UsernameSchema,
} from '../utils/validation.ts';
import { analyzeDomain } from './domainService.ts';
import { analyzeEmail } from './emailService.ts';
import { correlateInvestigation } from './intelligenceEngine.ts';
import { analyzeIp } from './ipService.ts';
import { analyzeUrl } from './urlService.ts';
import { analyzeUsername } from './usernameService.ts';

const CORRELATION_DISCLAIMER =
  'OSINTX correlates exclusively public technical telemetry and permitted public APIs. Shared handles or shared cloud/CDN infrastructure do not by themselves prove shared identity or malicious intent; verify critical attribution independently.';

const SHARED_PROVIDER_KEYWORDS = [
  'cloudflare',
  'akamai',
  'fastly',
  'amazon',
  'aws',
  'google',
  'microsoft',
  'azure',
  'digitalocean',
  'linode',
  'hetzner',
  'ovh',
  'proton',
  'mimecast',
  'pphosted',
  'squarespace',
  'shopify',
  'wix',
  'vercel',
  'netlify',
  'github.io',
];

// In-memory LRU store for active correlation graphs (max 40 entries)
const correlationStore = new Map<string, CorrelationGraphResult>();

export function getStoredCorrelation(id: string): CorrelationGraphResult | undefined {
  return correlationStore.get(id);
}

export function saveStoredCorrelation(graph: CorrelationGraphResult): void {
  if (correlationStore.has(graph.id)) {
    correlationStore.delete(graph.id);
  }
  correlationStore.set(graph.id, graph);
  if (correlationStore.size > 40) {
    const oldestKey = correlationStore.keys().next().value;
    if (oldestKey) correlationStore.delete(oldestKey);
  }
}

function normalizeRootDomain(host: string): string {
  const clean = host.toLowerCase().replace(/\.+$/, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  return parts.slice(-2).join('.');
}

function isSharedInfrastructureLabel(label: string): boolean {
  const lower = label.toLowerCase();
  return SHARED_PROVIDER_KEYWORDS.some((kw) => lower.includes(kw));
}

function tokenizeName(name: string | null | undefined): string[] {
  if (!name) return [];
  return name
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 2);
}

function scoreToRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  if (score > 0) return 'low';
  return 'informational';
}

function computeEdgeConfidence(params: {
  sourceReliability: number;
  evidenceDirectness: number;
  verificationStatus: CorrelationVerificationStatus;
  rationale: string;
}): {
  confidenceScore: number;
  confidenceLevel: CorrelationConfidenceLevel;
  confidenceFactors: CorrelationEdge['confidenceFactors'];
} {
  const verificationWeight =
    params.verificationStatus === 'verified'
      ? 1.0
      : params.verificationStatus === 'corroborated'
      ? 0.88
      : 0.48;

  const raw = (params.sourceReliability * 0.45 + params.evidenceDirectness * 0.55) * verificationWeight;
  const confidenceScore = Math.max(5, Math.min(99, Math.round(raw)));
  const confidenceLevel: CorrelationConfidenceLevel =
    confidenceScore >= 75 ? 'high' : confidenceScore >= 48 ? 'moderate' : 'low';

  return {
    confidenceScore,
    confidenceLevel,
    confidenceFactors: {
      sourceReliability: params.sourceReliability,
      verificationWeight: Math.round(verificationWeight * 100),
      evidenceDirectness: params.evidenceDirectness,
      rationale: params.rationale,
    },
  };
}

export async function runModuleForSeed(seed: CorrelationSeed): Promise<InvestigationResult> {
  const raw = seed.target.trim();
  if (seed.targetType === 'domain') {
    const parsed = DomainSchema.parse(raw);
    const { data, sources, timeline } = await analyzeDomain(parsed);
    return correlateInvestigation({
      target: raw,
      normalizedTarget: parsed,
      targetType: 'domain',
      module: { type: 'domain', data },
      sources,
      timeline,
    });
  }
  if (seed.targetType === 'ip') {
    const parsed = IpSchema.parse(raw);
    const { data, sources, timeline } = await analyzeIp(parsed);
    return correlateInvestigation({
      target: raw,
      normalizedTarget: parsed,
      targetType: 'ip',
      module: { type: 'ip', data },
      sources,
      timeline,
    });
  }
  if (seed.targetType === 'url') {
    const parsed = UrlSchema.parse(raw);
    const { data, sources, timeline } = await analyzeUrl(parsed);
    return correlateInvestigation({
      target: raw,
      normalizedTarget: parsed,
      targetType: 'url',
      module: { type: 'url', data },
      sources,
      timeline,
    });
  }
  if (seed.targetType === 'email') {
    const parsed = EmailSchema.parse(raw);
    const { data, sources, timeline } = await analyzeEmail(parsed);
    return correlateInvestigation({
      target: raw,
      normalizedTarget: parsed,
      targetType: 'email',
      module: { type: 'email', data },
      sources,
      timeline,
    });
  }
  const parsed = UsernameSchema.parse(raw.replace(/^@+/, ''));
  const { data, sources, timeline } = await analyzeUsername(parsed);
  return correlateInvestigation({
    target: raw,
    normalizedTarget: parsed,
    targetType: 'username',
    module: { type: 'username', data },
    sources,
    timeline,
  });
}

const VERIFICATION_RANK: Record<CorrelationVerificationStatus, number> = {
  unconfirmed: 1,
  corroborated: 2,
  verified: 3,
};

const RISK_RANK: Record<RiskLevel, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function buildCorrelationGraphFromInvestigations(params: {
  id?: string;
  objective: string;
  seeds: CorrelationSeed[];
  investigations: InvestigationResult[];
  createdAt?: string;
  previousGraph?: CorrelationGraphResult;
}): CorrelationGraphResult {
  const now = new Date().toISOString();
  const createdAt = params.createdAt || now;
  const graphId = params.id || `corr_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

  // Deduplicate investigations by targetType + normalizedTarget (keep newest)
  const invMap = new Map<string, InvestigationResult>();
  for (const inv of params.investigations) {
    const key = `${inv.targetType}:${inv.normalizedTarget.toLowerCase()}`;
    const existing = invMap.get(key);
    if (!existing || new Date(inv.executedAt).getTime() >= new Date(existing.executedAt).getTime()) {
      invMap.set(key, inv);
    }
  }
  const investigations = [...invMap.values()];
  const investigatedSet = new Set(invMap.keys());

  const nodeMap = new Map<string, CorrelationNode>();
  const edgeMap = new Map<string, CorrelationEdge>();

  function upsertNode(input: {
    id: string;
    type: CorrelationNodeType;
    label: string;
    normalizedValue: string;
    verificationStatus: CorrelationVerificationStatus;
    confirmed: boolean;
    expandable?: boolean;
    expandTargetType?: TargetType;
    expandQuery?: string;
    source: string;
    confidenceScore: number;
    riskLevel?: RiskLevel;
    metadata?: Record<string, string | number | boolean | null>;
    attributes?: Array<{ key: string; value: string }>;
    externalUrl?: string;
  }): CorrelationNode {
    const existing = nodeMap.get(input.id);
    const expandKey =
      input.expandTargetType && input.expandQuery
        ? `${input.expandTargetType}:${input.expandQuery.toLowerCase()}`
        : null;
    const isExpanded = Boolean(expandKey && investigatedSet.has(expandKey));

    if (!existing) {
      const node: CorrelationNode = {
        id: input.id,
        type: input.type,
        label: input.label,
        normalizedValue: input.normalizedValue,
        verificationStatus: input.verificationStatus,
        confirmed: input.confirmed,
        expandable: Boolean(input.expandable),
        expandTargetType: input.expandTargetType,
        expandQuery: input.expandQuery,
        expanded: isExpanded,
        sourceCount: 1,
        sources: [input.source],
        confidenceScore: input.confidenceScore,
        riskLevel: input.riskLevel || 'informational',
        metadata: input.metadata || {},
        attributes: input.attributes || [],
        externalUrl: input.externalUrl,
        firstSeenAt: now,
      };
      nodeMap.set(input.id, node);
      return node;
    }

    if (!existing.sources.includes(input.source)) {
      existing.sources.push(input.source);
      existing.sourceCount = existing.sources.length;
    }
    if (VERIFICATION_RANK[input.verificationStatus] > VERIFICATION_RANK[existing.verificationStatus]) {
      existing.verificationStatus = input.verificationStatus;
    }
    existing.confirmed = existing.confirmed || input.confirmed;
    existing.confidenceScore = Math.max(existing.confidenceScore, input.confidenceScore);
    if (input.riskLevel && RISK_RANK[input.riskLevel] > RISK_RANK[existing.riskLevel]) {
      existing.riskLevel = input.riskLevel;
    }
    if (isExpanded) existing.expanded = true;
    if (input.externalUrl && !existing.externalUrl) existing.externalUrl = input.externalUrl;
    if (input.metadata) {
      existing.metadata = { ...existing.metadata, ...input.metadata };
    }
    if (input.attributes) {
      const attrKeys = new Set(existing.attributes.map((a) => `${a.key}:${a.value}`));
      for (const attr of input.attributes) {
        if (!attrKeys.has(`${attr.key}:${attr.value}`)) {
          existing.attributes.push(attr);
        }
      }
    }
    return existing;
  }

  function addEdge(input: {
    source: string;
    target: string;
    relationshipType: CorrelationRelationshipType;
    label: string;
    evidence: string;
    dataSource: string;
    explanation: string;
    verificationStatus: CorrelationVerificationStatus;
    sourceReliability: number;
    evidenceDirectness: number;
    rationale: string;
  }) {
    if (input.source === input.target) return;
    const edgeId = `edge:${input.source}__${input.relationshipType}__${input.target}`;
    const conf = computeEdgeConfidence({
      sourceReliability: input.sourceReliability,
      evidenceDirectness: input.evidenceDirectness,
      verificationStatus: input.verificationStatus,
      rationale: input.rationale,
    });

    const existing = edgeMap.get(edgeId);
    if (existing && existing.confidenceScore >= conf.confidenceScore) {
      return;
    }

    edgeMap.set(edgeId, {
      id: edgeId,
      source: input.source,
      target: input.target,
      relationshipType: input.relationshipType,
      label: input.label,
      evidence: input.evidence,
      dataSource: input.dataSource,
      explanation: input.explanation,
      confidenceScore: conf.confidenceScore,
      confidenceLevel: conf.confidenceLevel,
      verificationStatus: input.verificationStatus,
      confidenceFactors: conf.confidenceFactors,
      timestamp: now,
    });
  }

  // Track infrastructure & identity correlation indexes
  const domainToIps = new Map<string, string[]>();
  const ipToDomains = new Map<string, string[]>();
  const domainToNs = new Map<string, string[]>();
  const nsToDomains = new Map<string, string[]>();
  const domainToMx = new Map<string, string[]>();
  const mxToDomains = new Map<string, string[]>();
  const asnToEntities = new Map<string, string[]>();
  const sanToDomains = new Map<string, string[]>();

  const conflicts: CorrelationConflict[] = [];
  const missingSet = new Set<string>();
  const indicatorMap = new Map<string, IntelligenceIndicator>();
  const sourceMap = new Map<string, SourceReference>();

  // Ingest every investigation result into normalized nodes & edges
  for (const inv of investigations) {
    for (const ind of inv.indicators) {
      const k = `${ind.id}:${ind.title}`;
      if (!indicatorMap.has(k)) {
        indicatorMap.set(k, ind);
      }
    }
    for (const src of inv.sources) {
      const k = `${src.name}:${src.status}`;
      if (!sourceMap.has(k)) {
        sourceMap.set(k, src);
      }
      if (src.status === 'unavailable' || src.status === 'skipped') {
        missingSet.add(`${src.name} (${inv.normalizedTarget}): ${src.note}`);
      }
    }

    if (inv.module.type === 'domain') {
      const d = inv.module.data;
      const domId = `domain:${d.domain.toLowerCase()}`;
      upsertNode({
        id: domId,
        type: 'domain',
        label: d.domain,
        normalizedValue: d.domain.toLowerCase(),
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: 'domain',
        expandQuery: d.domain,
        source: 'OSINTX Domain Module',
        confidenceScore: inv.confidenceScore,
        riskLevel: inv.riskLevel,
        externalUrl: `https://${d.domain}`,
        metadata: {
          registrar: d.rdap.registrar,
          ageDays: d.rdap.ageDays,
          sslIssuer: d.ssl.issuer,
          spfPresent: Boolean(d.dns.spfRecord),
          dmarcPresent: Boolean(d.dns.dmarcRecord),
        },
        attributes: [
          { key: 'Registrar', value: d.rdap.registrar || 'Not disclosed' },
          { key: 'Domain Age', value: d.rdap.ageDays !== null ? `${d.rdap.ageDays} days` : 'Unknown' },
          { key: 'TLS Issuer', value: d.ssl.issuer || 'Unavailable' },
          { key: 'SPF / DMARC', value: `${d.dns.spfRecord ? 'SPF' : 'No SPF'} / ${d.dns.dmarcRecord ? 'DMARC' : 'No DMARC'}` },
        ],
      });

      // A & AAAA IPs
      for (const ip of [...d.dns.a, ...d.dns.aaaa].slice(0, 8)) {
        const ipId = `ip:${ip.toLowerCase()}`;
        upsertNode({
          id: ipId,
          type: 'ip',
          label: ip,
          normalizedValue: ip.toLowerCase(),
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'ip',
          expandQuery: ip,
          source: 'Public DNS Resolver',
          confidenceScore: 95,
          attributes: [{ key: 'Discovered Via', value: `DNS A/AAAA record for ${d.domain}` }],
        });
        addEdge({
          source: domId,
          target: ipId,
          relationshipType: 'resolves_to',
          label: 'DNS A/AAAA',
          evidence: `${d.domain} resolved to ${ip} via live DNS query.`,
          dataSource: 'Public DNS Resolver',
          explanation: 'Active DNS resource record maps the domain hostname directly to this IP address.',
          verificationStatus: 'verified',
          sourceReliability: 96,
          evidenceDirectness: 95,
          rationale: 'Direct authoritative/recursive DNS record resolution (source=96, directness=95, verified).',
        });

        domainToIps.set(domId, [...(domainToIps.get(domId) || []), ipId]);
        ipToDomains.set(ipId, [...(ipToDomains.get(ipId) || []), domId]);
      }

      // Nameservers
      for (const nsHost of d.dns.ns.slice(0, 4)) {
        const cleanNs = nsHost.toLowerCase().replace(/\.+$/, '');
        const nsId = `infrastructure:ns:${cleanNs}`;
        upsertNode({
          id: nsId,
          type: 'infrastructure',
          label: `NS: ${cleanNs}`,
          normalizedValue: cleanNs,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'domain',
          expandQuery: normalizeRootDomain(cleanNs),
          source: 'Public DNS Resolver',
          confidenceScore: 94,
          attributes: [{ key: 'Record Type', value: 'DNS Nameserver (NS)' }],
        });
        addEdge({
          source: domId,
          target: nsId,
          relationshipType: 'uses_nameserver',
          label: 'Nameserver',
          evidence: `NS record ${cleanNs} returned for ${d.domain}.`,
          dataSource: 'Public DNS Resolver',
          explanation: 'Domain delegates authoritative DNS zone resolution to this nameserver.',
          verificationStatus: 'verified',
          sourceReliability: 96,
          evidenceDirectness: 92,
          rationale: 'Authoritative NS record lookup (source=96, directness=92, verified).',
        });
        domainToNs.set(domId, [...(domainToNs.get(domId) || []), cleanNs]);
        nsToDomains.set(cleanNs, [...(nsToDomains.get(cleanNs) || []), domId]);
      }

      // Mail Exchangers
      for (const mx of d.dns.mx.slice(0, 4)) {
        const cleanMx = mx.exchange.toLowerCase().replace(/\.+$/, '');
        const mxId = `infrastructure:mx:${cleanMx}`;
        upsertNode({
          id: mxId,
          type: 'infrastructure',
          label: `MX: ${cleanMx}`,
          normalizedValue: cleanMx,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'domain',
          expandQuery: normalizeRootDomain(cleanMx),
          source: 'Public DNS Resolver',
          confidenceScore: 94,
          attributes: [
            { key: 'Record Type', value: 'Mail Exchanger (MX)' },
            { key: 'Priority', value: String(mx.priority) },
          ],
        });
        addEdge({
          source: domId,
          target: mxId,
          relationshipType: 'routes_mail_via',
          label: `MX (${mx.priority})`,
          evidence: `MX ${cleanMx} (priority ${mx.priority}) published for ${d.domain}.`,
          dataSource: 'Public DNS Resolver',
          explanation: 'Inbound email for this domain is routed through this mail exchanger.',
          verificationStatus: 'verified',
          sourceReliability: 95,
          evidenceDirectness: 92,
          rationale: 'DNS MX record resolution (source=95, directness=92, verified).',
        });
        domainToMx.set(domId, [...(domainToMx.get(domId) || []), cleanMx]);
        mxToDomains.set(cleanMx, [...(mxToDomains.get(cleanMx) || []), domId]);
      }

      // RDAP Registrar Organisation
      if (d.rdap.available && d.rdap.registrar) {
        const regNorm = d.rdap.registrar.trim().toLowerCase();
        const orgId = `organisation:${regNorm}`;
        upsertNode({
          id: orgId,
          type: 'organisation',
          label: d.rdap.registrar,
          normalizedValue: regNorm,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: false,
          source: 'Authoritative RDAP Registry',
          confidenceScore: 92,
          attributes: [
            { key: 'Role', value: 'Domain Registrar' },
            { key: 'RDAP Handle', value: d.rdap.handle || 'Not provided' },
          ],
        });
        addEdge({
          source: domId,
          target: orgId,
          relationshipType: 'registered_with',
          label: 'Registrar',
          evidence: `RDAP registrar entity "${d.rdap.registrar}" listed for ${d.domain}.`,
          dataSource: 'Authoritative RDAP Registry (IANA Bootstrap)',
          explanation: 'Domain registration record identifies this registrar organization.',
          verificationStatus: 'verified',
          sourceReliability: 95,
          evidenceDirectness: 90,
          rationale: 'Authoritative RIR/TLD RDAP registration metadata (source=95, directness=90, verified).',
        });
      }

      // SSL Certificate node & SANs
      if (d.ssl.available && d.ssl.subjectCN) {
        const certKey = `${d.ssl.subjectCN.toLowerCase()}__${(d.ssl.issuer || 'unknown').toLowerCase()}`;
        const certId = `infrastructure:tls:${certKey}`;
        upsertNode({
          id: certId,
          type: 'infrastructure',
          label: `TLS: ${d.ssl.subjectCN}`,
          normalizedValue: certKey,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: false,
          source: 'TLS X.509 Handshake',
          confidenceScore: 95,
          attributes: [
            { key: 'Subject CN', value: d.ssl.subjectCN },
            { key: 'Issuer', value: d.ssl.issuer || 'Unknown' },
            { key: 'SAN Count', value: String(d.ssl.sanCount) },
            { key: 'Protocol', value: d.ssl.protocol || 'TLS' },
          ],
        });
        addEdge({
          source: domId,
          target: certId,
          relationshipType: 'secured_by_tls',
          label: 'TLS Cert',
          evidence: `Port 443 TLS handshake presented certificate CN="${d.ssl.subjectCN}" issued by "${d.ssl.issuer || 'Unknown'}".`,
          dataSource: 'TLS X.509 Certificate Handshake',
          explanation: 'Live port 443 TLS handshake verified the cryptographic certificate served by this host.',
          verificationStatus: 'verified',
          sourceReliability: 96,
          evidenceDirectness: 96,
          rationale: 'Live X.509 peer certificate handshake (source=96, directness=96, verified).',
        });

        for (const san of d.ssl.sanSample) {
          const cleanSan = san.toLowerCase().replace(/^\*\./, '');
          sanToDomains.set(cleanSan, [...(sanToDomains.get(cleanSan) || []), domId]);
        }
      }
    } else if (inv.module.type === 'ip') {
      const p = inv.module.data;
      const ipId = `ip:${p.ip.toLowerCase()}`;
      upsertNode({
        id: ipId,
        type: 'ip',
        label: p.ip,
        normalizedValue: p.ip.toLowerCase(),
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: 'ip',
        expandQuery: p.ip,
        source: 'OSINTX IP Module',
        confidenceScore: inv.confidenceScore,
        riskLevel: inv.riskLevel,
        metadata: {
          asn: p.network.asn,
          org: p.network.org || p.network.networkName,
          country: p.geolocation.country,
          city: p.geolocation.city,
          cidr: p.network.cidr,
        },
        attributes: [
          { key: 'ASN', value: p.network.asn || 'Unknown' },
          { key: 'Organization', value: p.network.org || p.network.networkName || 'Unknown' },
          {
            key: 'Location',
            value: p.geolocation.available ? `${p.geolocation.city || '?'}, ${p.geolocation.country || '?'}` : 'Unavailable',
          },
          { key: 'CIDR', value: p.network.cidr || 'Unknown' },
        ],
      });

      // Reverse DNS PTR domains
      for (const ptrHost of p.reverseDns.slice(0, 4)) {
        const cleanPtr = ptrHost.toLowerCase().replace(/\.+$/, '');
        const ptrDomId = `domain:${cleanPtr}`;
        upsertNode({
          id: ptrDomId,
          type: 'domain',
          label: cleanPtr,
          normalizedValue: cleanPtr,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'domain',
          expandQuery: cleanPtr,
          source: 'Public Reverse DNS (PTR)',
          confidenceScore: 90,
          externalUrl: `https://${cleanPtr}`,
          attributes: [{ key: 'Discovered Via', value: `PTR record for ${p.ip}` }],
        });
        addEdge({
          source: ipId,
          target: ptrDomId,
          relationshipType: 'reverse_dns_ptr',
          label: 'PTR Record',
          evidence: `Reverse DNS PTR lookup for ${p.ip} returned "${cleanPtr}".`,
          dataSource: 'Public Reverse DNS (PTR)',
          explanation: 'Network operator published a PTR hostname mapping for this IP address.',
          verificationStatus: 'verified',
          sourceReliability: 93,
          evidenceDirectness: 88,
          rationale: 'Reverse DNS PTR query (source=93, directness=88, verified).',
        });
      }

      // Network Organisation / ASN
      const orgLabel = p.network.org || p.network.isp || p.network.networkName;
      if (orgLabel) {
        const orgKey = (p.network.asn ? `${p.network.asn} ${orgLabel}` : orgLabel).toLowerCase();
        const orgId = `organisation:${orgKey}`;
        upsertNode({
          id: orgId,
          type: 'organisation',
          label: p.network.asn ? `${orgLabel} (${p.network.asn})` : orgLabel,
          normalizedValue: orgKey,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: false,
          source: 'ipwho.is & RDAP RIR',
          confidenceScore: 90,
          attributes: [
            { key: 'ASN', value: p.network.asn || 'Unknown' },
            { key: 'Netblock', value: p.network.cidr || 'Unknown' },
            { key: 'Abuse Email', value: p.network.abuseContact || 'Not disclosed' },
          ],
        });
        addEdge({
          source: ipId,
          target: orgId,
          relationshipType: 'allocated_to_asn',
          label: p.network.asn || 'Network Owner',
          evidence: `RIR RDAP & ASN telemetry allocate ${p.ip} to ${orgLabel} (${p.network.cidr || 'netblock'}).`,
          dataSource: 'RDAP Regional Internet Registry / ipwho.is',
          explanation: 'Regional Internet Registry allocation assigns routing ownership of this IP range.',
          verificationStatus: 'verified',
          sourceReliability: 92,
          evidenceDirectness: 92,
          rationale: 'RIR RDAP & BGP ASN telemetry (source=92, directness=92, verified).',
        });
        if (p.network.asn) {
          asnToEntities.set(orgId, [...(asnToEntities.get(orgId) || []), ipId]);
        }
      }

      // Abuse contact email if disclosed
      if (p.network.abuseContact && p.network.abuseContact.includes('@')) {
        const cleanAbuse = p.network.abuseContact.trim().toLowerCase();
        const emailId = `email:${cleanAbuse}`;
        upsertNode({
          id: emailId,
          type: 'email',
          label: cleanAbuse,
          normalizedValue: cleanAbuse,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'email',
          expandQuery: cleanAbuse,
          source: 'RDAP Regional Internet Registry',
          confidenceScore: 88,
          attributes: [{ key: 'Role', value: 'RIR Network Abuse Contact' }],
        });
        addEdge({
          source: ipId,
          target: emailId,
          relationshipType: 'uses_email_domain',
          label: 'Abuse Contact',
          evidence: `RDAP RIR record for ${p.ip} lists abuse contact ${cleanAbuse}.`,
          dataSource: 'RDAP Regional Internet Registry',
          explanation: 'Official RIR registration exposes this abuse reporting mailbox.',
          verificationStatus: 'verified',
          sourceReliability: 93,
          evidenceDirectness: 88,
          rationale: 'Authoritative RIR abuse vCard field (source=93, directness=88, verified).',
        });
      }
    } else if (inv.module.type === 'url') {
      const u = inv.module.data;
      const urlId = `url:${u.submittedUrl.toLowerCase()}`;
      upsertNode({
        id: urlId,
        type: 'url',
        label: u.submittedUrl,
        normalizedValue: u.submittedUrl.toLowerCase(),
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: 'url',
        expandQuery: u.submittedUrl,
        source: 'OSINTX URL Scanner',
        confidenceScore: inv.confidenceScore,
        riskLevel: inv.riskLevel,
        externalUrl: u.submittedUrl,
        attributes: [
          { key: 'HTTP Status', value: u.httpInspection.statusCode ? String(u.httpInspection.statusCode) : 'Unreachable' },
          { key: 'OpenPhish', value: u.threatIntel.urlhausStatus.toUpperCase() },
          { key: 'Final URL', value: u.finalUrl || u.submittedUrl },
        ],
      });

      const hostLower = u.hostname.toLowerCase();
      const hostIsIp = /^[0-9.]+$/.test(hostLower) || hostLower.includes(':');
      const hostNodeId = hostIsIp ? `ip:${hostLower}` : `domain:${hostLower}`;
      upsertNode({
        id: hostNodeId,
        type: hostIsIp ? 'ip' : 'domain',
        label: hostLower,
        normalizedValue: hostLower,
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: hostIsIp ? 'ip' : 'domain',
        expandQuery: hostLower,
        source: 'URL Parser',
        confidenceScore: 95,
        externalUrl: hostIsIp ? undefined : `https://${hostLower}`,
        attributes: [{ key: 'Role', value: 'URL Hostname Target' }],
      });
      addEdge({
        source: urlId,
        target: hostNodeId,
        relationshipType: 'hosted_on_domain',
        label: 'Hosted On',
        evidence: `URL "${u.submittedUrl}" parses directly to host "${hostLower}".`,
        dataSource: 'SSRF-Guarded URL Inspector',
        explanation: 'HTTP/HTTPS request targets this domain or IP host.',
        verificationStatus: 'verified',
        sourceReliability: 98,
        evidenceDirectness: 98,
        rationale: 'Deterministic RFC 3986 URL host parsing (source=98, directness=98, verified).',
      });

      if (u.finalUrl && u.finalUrl.toLowerCase() !== u.submittedUrl.toLowerCase()) {
        const finalId = `url:${u.finalUrl.toLowerCase()}`;
        upsertNode({
          id: finalId,
          type: 'url',
          label: u.finalUrl,
          normalizedValue: u.finalUrl.toLowerCase(),
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'url',
          expandQuery: u.finalUrl,
          source: 'HTTP Redirect Trace',
          confidenceScore: 92,
          externalUrl: u.finalUrl,
          attributes: [{ key: 'Role', value: `Final redirect target (${u.httpInspection.redirectCount} hop(s))` }],
        });
        addEdge({
          source: urlId,
          target: finalId,
          relationshipType: 'redirects_to',
          label: `Redirects (${u.httpInspection.redirectCount}x)`,
          evidence: `Live HTTP inspection traced ${u.httpInspection.redirectCount} redirect hop(s) to ${u.finalUrl}.`,
          dataSource: 'SSRF-Guarded HTTP Header Inspector',
          explanation: 'Server issued HTTP 3xx Location headers leading to the final destination URL.',
          verificationStatus: 'verified',
          sourceReliability: 95,
          evidenceDirectness: 95,
          rationale: 'Live HTTP 3xx redirect chain capture (source=95, directness=95, verified).',
        });
      }
    } else if (inv.module.type === 'email') {
      const e = inv.module.data;
      const emailId = `email:${e.email.toLowerCase()}`;
      upsertNode({
        id: emailId,
        type: 'email',
        label: e.email,
        normalizedValue: e.email.toLowerCase(),
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: 'email',
        expandQuery: e.email,
        source: 'OSINTX Email Analysis',
        confidenceScore: inv.confidenceScore,
        riskLevel: inv.riskLevel,
        attributes: [
          { key: 'Mail Provider', value: e.mailPosture.mailProviderGuess || 'Unknown' },
          { key: 'Disposable', value: e.isDisposable ? 'Yes' : 'No' },
          { key: 'Role Account', value: e.isRoleAccount ? 'Yes' : 'No' },
          { key: 'Gravatar', value: e.publicGravatar.exists ? 'Public profile hash found' : 'None found' },
        ],
      });

      const domLower = e.domain.toLowerCase();
      const domId = `domain:${domLower}`;
      upsertNode({
        id: domId,
        type: 'domain',
        label: domLower,
        normalizedValue: domLower,
        verificationStatus: e.mailPosture.domainResolves ? 'verified' : 'unconfirmed',
        confirmed: e.mailPosture.domainResolves,
        expandable: true,
        expandTargetType: 'domain',
        expandQuery: domLower,
        source: 'Public DNS Mail Posture',
        confidenceScore: e.mailPosture.domainResolves ? 94 : 45,
        externalUrl: `https://${domLower}`,
        attributes: [
          { key: 'MX Count', value: String(e.mailPosture.mxRecords.length) },
          { key: 'SPF / DMARC', value: `${e.mailPosture.hasSpf ? 'SPF' : 'No SPF'} / ${e.mailPosture.hasDmarc ? 'DMARC' : 'No DMARC'}` },
        ],
      });
      addEdge({
        source: emailId,
        target: domId,
        relationshipType: 'uses_email_domain',
        label: 'Email Domain',
        evidence: `Email address "${e.email}" uses domain "${domLower}" (domainResolves=${e.mailPosture.domainResolves}, MX=${e.mailPosture.mxRecords.length}).`,
        dataSource: 'RFC Email Parser & DNS Mail Posture',
        explanation: 'Email host portion links this address to its domain mail infrastructure.',
        verificationStatus: e.mailPosture.domainResolves ? 'verified' : 'unconfirmed',
        sourceReliability: 96,
        evidenceDirectness: 95,
        rationale: 'Direct RFC email domain extraction verified with DNS MX/TXT lookup.',
      });

      for (const mx of e.mailPosture.mxRecords.slice(0, 3)) {
        const cleanMx = mx.exchange.toLowerCase().replace(/\.+$/, '');
        const mxId = `infrastructure:mx:${cleanMx}`;
        upsertNode({
          id: mxId,
          type: 'infrastructure',
          label: `MX: ${cleanMx}`,
          normalizedValue: cleanMx,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: true,
          expandTargetType: 'domain',
          expandQuery: normalizeRootDomain(cleanMx),
          source: 'Public DNS Mail Posture',
          confidenceScore: 93,
          attributes: [{ key: 'Priority', value: String(mx.priority) }],
        });
        addEdge({
          source: domId,
          target: mxId,
          relationshipType: 'routes_mail_via',
          label: `MX (${mx.priority})`,
          evidence: `MX record ${cleanMx} found for email domain ${domLower}.`,
          dataSource: 'Public DNS Mail Posture',
          explanation: 'Email domain routes inbound mail via this mail server.',
          verificationStatus: 'verified',
          sourceReliability: 95,
          evidenceDirectness: 92,
          rationale: 'DNS MX resolution for email domain.',
        });
        domainToMx.set(domId, [...(domainToMx.get(domId) || []), cleanMx]);
        mxToDomains.set(cleanMx, [...(mxToDomains.get(cleanMx) || []), domId]);
      }

      if (e.publicGravatar.exists) {
        const gravId = `social_profile:gravatar:${e.publicGravatar.sha256Hash.slice(0, 16)}`;
        const gravUrl = `https://www.gravatar.com/avatar/${e.publicGravatar.sha256Hash}`;
        upsertNode({
          id: gravId,
          type: 'social_profile',
          label: `Gravatar (${e.localPart})`,
          normalizedValue: e.publicGravatar.sha256Hash,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: false,
          source: 'Gravatar Public Directory',
          confidenceScore: 88,
          externalUrl: gravUrl,
          attributes: [{ key: 'SHA-256 Hash', value: e.publicGravatar.sha256Hash }],
        });
        addEdge({
          source: emailId,
          target: gravId,
          relationshipType: 'has_public_gravatar',
          label: 'Gravatar Match',
          evidence: `HEAD ${gravUrl}?d=404 returned HTTP 200.`,
          dataSource: 'Gravatar Public Avatar Directory',
          explanation: 'SHA-256 hash of this email matches an active public Gravatar entry.',
          verificationStatus: 'verified',
          sourceReliability: 90,
          evidenceDirectness: 92,
          rationale: 'Cryptographic SHA-256 email hash check against Gravatar (source=90, directness=92, verified).',
        });
      }
    } else if (inv.module.type === 'username') {
      const u = inv.module.data;
      const cleanHandle = u.normalizedUsername.toLowerCase();
      const userNodeId = `username:${cleanHandle}`;
      upsertNode({
        id: userNodeId,
        type: 'username',
        label: `@${cleanHandle}`,
        normalizedValue: cleanHandle,
        verificationStatus: 'verified',
        confirmed: true,
        expandable: true,
        expandTargetType: 'username',
        expandQuery: cleanHandle,
        source: 'OSINTX Username Discovery',
        confidenceScore: inv.confidenceScore,
        riskLevel: inv.riskLevel,
        attributes: [
          { key: 'Found Profiles', value: String(u.foundCount) },
          { key: 'Unverified / Gated', value: String(u.unverifiedCount) },
          { key: 'Not Found', value: String(u.notFoundCount) },
        ],
      });

      const foundProfiles = u.platforms.filter((p) => p.status === 'found');
      const foundProfileUrls = new Set(foundProfiles.map((p) => p.profileUrl.toLowerCase().replace(/\/+$/, '')));

      // Track corroboration across found profiles for identity node
      const domainToProfileIds = new Map<string, string[]>();
      const corroboratedProfileIds = new Set<string>();
      const displayNamesSeen: Array<{ platform: string; name: string; profileId: string }> = [];

      for (const p of foundProfiles) {
        const spId = `social_profile:${p.platformId}:${cleanHandle}`;
        const methodReliability =
          p.method === 'official_api' ? 93 : p.method === 'oembed' ? 84 : 76;

        upsertNode({
          id: spId,
          type: 'social_profile',
          label: `${p.platform} (@${cleanHandle})`,
          normalizedValue: `${p.platformId}:${cleanHandle}`,
          verificationStatus: 'verified',
          confirmed: true,
          expandable: false,
          source: `${p.platform} (${p.method})`,
          confidenceScore: methodReliability,
          externalUrl: p.profileUrl,
          metadata: {
            platform: p.platform,
            displayName: p.displayName,
            metrics: p.publicMetrics,
          },
          attributes: [
            { key: 'Platform', value: p.platform },
            { key: 'Display Name', value: p.displayName || 'Not published' },
            { key: 'Metrics', value: p.publicMetrics || 'N/A' },
            { key: 'Verification', value: p.evidence },
          ],
        });

        addEdge({
          source: userNodeId,
          target: spId,
          relationshipType: 'found_on_platform',
          label: p.platform,
          evidence: p.evidence,
          dataSource: `${p.platform} (${p.method})`,
          explanation: `Live lookup confirmed an active public handle at ${p.profileUrl}.`,
          verificationStatus: 'verified',
          sourceReliability: methodReliability,
          evidenceDirectness: 92,
          rationale: `Direct platform verification via ${p.method} (HTTP ${p.httpStatus ?? 'N/A'}).`,
        });

        if (p.platformId === 'keybase') {
          corroboratedProfileIds.add(spId);
        }

        if (p.displayName) {
          displayNamesSeen.push({ platform: p.platform, name: p.displayName, profileId: spId });
        }

        // Extracted bio/website links from public profile
        for (const extUrl of p.extractedLinks.slice(0, 4)) {
          try {
            const parsed = new URL(extUrl);
            const urlNodeId = `url:${extUrl.toLowerCase()}`;
            const hostClean = parsed.hostname.toLowerCase();
            const rootHost = normalizeRootDomain(hostClean);

            upsertNode({
              id: urlNodeId,
              type: 'url',
              label: extUrl,
              normalizedValue: extUrl.toLowerCase(),
              verificationStatus: 'verified',
              confirmed: true,
              expandable: true,
              expandTargetType: 'url',
              expandQuery: extUrl,
              source: `${p.platform} Public Bio/Profile`,
              confidenceScore: 86,
              externalUrl: extUrl,
              attributes: [{ key: 'Linked From', value: `${p.platform} (@${cleanHandle})` }],
            });

            addEdge({
              source: spId,
              target: urlNodeId,
              relationshipType: 'links_to_url',
              label: 'Bio Link',
              evidence: `Public profile on ${p.platform} publishes URL ${extUrl}.`,
              dataSource: `${p.platform} Public API/Profile`,
              explanation: 'Profile owner explicitly published this outbound web link in their public bio/blog metadata.',
              verificationStatus: 'verified',
              sourceReliability: methodReliability,
              evidenceDirectness: 90,
              rationale: 'Explicit URL published directly in verified profile metadata.',
            });

            const domId = `domain:${hostClean}`;
            upsertNode({
              id: domId,
              type: 'domain',
              label: hostClean,
              normalizedValue: hostClean,
              verificationStatus: 'verified',
              confirmed: true,
              expandable: true,
              expandTargetType: 'domain',
              expandQuery: hostClean,
              source: `${p.platform} Bio URL Host`,
              confidenceScore: 85,
              externalUrl: `https://${hostClean}`,
              attributes: [{ key: 'Referenced In', value: `${p.platform} profile URL` }],
            });
            addEdge({
              source: urlNodeId,
              target: domId,
              relationshipType: 'hosted_on_domain',
              label: 'Domain Host',
              evidence: `Bio URL ${extUrl} resolves to hostname ${hostClean}.`,
              dataSource: 'URL Parser',
              explanation: 'Extracted domain from published profile link.',
              verificationStatus: 'verified',
              sourceReliability: 98,
              evidenceDirectness: 96,
              rationale: 'Deterministic URL hostname extraction.',
            });

            // Check if bio link directly references another found social profile URL
            const normalizedExtUrl = extUrl.toLowerCase().replace(/\/+$/, '');
            if (foundProfileUrls.has(normalizedExtUrl)) {
              corroboratedProfileIds.add(spId);
            }
            if (!isSharedInfrastructureLabel(rootHost)) {
              domainToProfileIds.set(rootHost, [...new Set([...(domainToProfileIds.get(rootHost) || []), spId])]);
            }
          } catch {
            // ignore malformed URL
          }
        }
      }

      // Any root non-platform domain linked from 2+ social profiles corroborates identity link
      for (const [rootDom, profileIds] of domainToProfileIds.entries()) {
        if (profileIds.length >= 2) {
          for (const pid of profileIds) {
            corroboratedProfileIds.add(pid);
          }
        } else if (profileIds.length === 1 && investigations.some((other) => other.module.type === 'domain' && normalizeRootDomain(other.normalizedTarget) === rootDom)) {
          corroboratedProfileIds.add(profileIds[0]);
        }
      }

      // Check conflicting display names across found profiles
      for (let i = 0; i < displayNamesSeen.length; i++) {
        for (let j = i + 1; j < displayNamesSeen.length; j++) {
          const a = displayNamesSeen[i];
          const b = displayNamesSeen[j];
          const tokensA = tokenizeName(a.name);
          const tokensB = tokenizeName(b.name);
          if (tokensA.length > 0 && tokensB.length > 0) {
            const overlap = tokensA.some((t) => tokensB.includes(t));
            if (!overlap && a.name.toLowerCase() !== cleanHandle && b.name.toLowerCase() !== cleanHandle) {
              conflicts.push({
                id: `conflict_name_${cleanHandle}_${a.platform}_${b.platform}`,
                title: `Divergent Display Names for @${cleanHandle}`,
                description: `${a.platform} displays "${a.name}" whereas ${b.platform} displays "${b.name}". Shared handles across platforms do not prove the same person controls both accounts.`,
                involvedNodeIds: [a.profileId, b.profileId],
                evidence: `${a.platform}="${a.name}" vs ${b.platform}="${b.name}"`,
              });
            }
          }
        }
      }

      // Identity Node (Explicitly Unconfirmed unless independently corroborated)
      if (foundProfiles.length > 0) {
        const isConfirmedIdentity = corroboratedProfileIds.size >= 2;
        const identityId = `identity:${cleanHandle}`;
        upsertNode({
          id: identityId,
          type: 'identity',
          label: isConfirmedIdentity
            ? `Public Identity: @${cleanHandle} (Corroborated)`
            : `Public Identity: @${cleanHandle} (Unconfirmed)`,
          normalizedValue: cleanHandle,
          verificationStatus: isConfirmedIdentity ? 'corroborated' : 'unconfirmed',
          confirmed: isConfirmedIdentity,
          expandable: false,
          source: 'OSINTX Identity Correlation',
          confidenceScore: isConfirmedIdentity ? 80 : 35,
          metadata: {
            confirmed: isConfirmedIdentity,
            corroboratedProfiles: corroboratedProfileIds.size,
            totalFoundProfiles: foundProfiles.length,
          },
          attributes: [
            {
              key: 'Attribution Status',
              value: isConfirmedIdentity
                ? `Corroborated across ${corroboratedProfileIds.size} profile(s) via shared public links/proofs`
                : 'Unconfirmed — handle match alone does not confirm shared ownership',
            },
            { key: 'Found Platforms', value: String(foundProfiles.length) },
          ],
        });

        for (const p of foundProfiles) {
          const spId = `social_profile:${p.platformId}:${cleanHandle}`;
          const isCorr = corroboratedProfileIds.has(spId);
          addEdge({
            source: identityId,
            target: spId,
            relationshipType: isCorr ? 'corroborated_identity_link' : 'candidate_handle_match',
            label: isCorr ? 'Corroborated Link' : 'Unconfirmed Handle Match',
            evidence: isCorr
              ? `Profile on ${p.platform} shares independent bio URL/proof corroboration with another node.`
              : `Exact handle string "@${cleanHandle}" found on ${p.platform}; no independent cross-account proof verified yet.`,
            dataSource: 'OSINTX Identity Correlation Rules',
            explanation: isCorr
              ? 'Cross-referenced public bio link or Keybase proof provides corroborating evidence beyond the handle string.'
              : 'Different people often register the same username independently. Treat as an unconfirmed hypothesis unless corroborated.',
            verificationStatus: isCorr ? 'corroborated' : 'unconfirmed',
            sourceReliability: isCorr ? 85 : 55,
            evidenceDirectness: isCorr ? 84 : 38,
            rationale: isCorr
              ? 'Corroborated via independent outbound link or identity proof (weight=88%).'
              : 'Lexical handle match only without independent corroboration (weight=48% cap).',
          });
        }
      }
    }
  }

  // Cross-Investigation Correlation Rules (Multi-target Infrastructure & Lexical Pivots)
  // 1. Shared IP across 2+ domains
  for (const [ipId, domIds] of ipToDomains.entries()) {
    const uniqueDoms = [...new Set(domIds)];
    if (uniqueDoms.length >= 2) {
      const ipNode = nodeMap.get(ipId);
      const ipLabel = ipNode?.label || ipId.replace('ip:', '');
      const orgAttr = ipNode?.attributes.find((a) => a.key === 'Organization')?.value || '';
      const sharedCloud = isSharedInfrastructureLabel(orgAttr);

      for (let i = 0; i < uniqueDoms.length; i++) {
        for (let j = i + 1; j < uniqueDoms.length; j++) {
          addEdge({
            source: uniqueDoms[i],
            target: uniqueDoms[j],
            relationshipType: 'shares_ip',
            label: sharedCloud ? 'Shared Cloud/CDN IP' : 'Shared Host IP',
            evidence: `Both domains resolve via DNS A/AAAA to ${ipLabel}${orgAttr ? ` (${orgAttr})` : ''}.`,
            dataSource: 'Cross-Target DNS Correlation',
            explanation: sharedCloud
              ? 'Domains share a public cloud/CDN IP address; co-tenancy on major CDNs is common and does not alone establish common ownership.'
              : 'Domains resolve to the same IP address, indicating shared hosting or unified infrastructure.',
            verificationStatus: sharedCloud ? 'corroborated' : 'verified',
            sourceReliability: 95,
            evidenceDirectness: sharedCloud ? 62 : 88,
            rationale: sharedCloud
              ? 'Verified DNS overlap on shared CDN/cloud IP; ownership directness discounted.'
              : 'Verified DNS IP overlap on non-major-CDN host.',
          });
        }
      }
    }
  }

  // 2. Shared Nameserver across 2+ domains
  for (const [nsHost, domIds] of nsToDomains.entries()) {
    const uniqueDoms = [...new Set(domIds)];
    if (uniqueDoms.length >= 2) {
      const sharedProvider = isSharedInfrastructureLabel(nsHost);
      for (let i = 0; i < uniqueDoms.length; i++) {
        for (let j = i + 1; j < uniqueDoms.length; j++) {
          addEdge({
            source: uniqueDoms[i],
            target: uniqueDoms[j],
            relationshipType: 'shares_nameserver',
            label: 'Shared NS',
            evidence: `Both domains delegate DNS to nameserver ${nsHost}.`,
            dataSource: 'Cross-Target DNS Correlation',
            explanation: sharedProvider
              ? 'Both domains use the same commercial DNS provider nameserver (common across unrelated sites).'
              : 'Both domains share a custom or specialized authoritative nameserver.',
            verificationStatus: 'corroborated',
            sourceReliability: 94,
            evidenceDirectness: sharedProvider ? 50 : 82,
            rationale: sharedProvider
              ? 'Commercial DNS provider overlap — low ownership specificity.'
              : 'Custom nameserver overlap across domains.',
          });
        }
      }
    }
  }

  // 3. Shared MX across 2+ domains
  for (const [mxHost, domIds] of mxToDomains.entries()) {
    const uniqueDoms = [...new Set(domIds)];
    if (uniqueDoms.length >= 2) {
      const sharedMail = isSharedInfrastructureLabel(mxHost);
      for (let i = 0; i < uniqueDoms.length; i++) {
        for (let j = i + 1; j < uniqueDoms.length; j++) {
          addEdge({
            source: uniqueDoms[i],
            target: uniqueDoms[j],
            relationshipType: 'shares_mx',
            label: 'Shared MX',
            evidence: `Both domains publish MX exchanger ${mxHost}.`,
            dataSource: 'Cross-Target DNS Correlation',
            explanation: sharedMail
              ? 'Both domains use the same major hosted email provider (e.g. Google/Microsoft/Cloudflare).'
              : 'Both domains route inbound mail through the same non-commodity mail server.',
            verificationStatus: 'corroborated',
            sourceReliability: 94,
            evidenceDirectness: sharedMail ? 48 : 80,
            rationale: sharedMail
              ? 'Major hosted email provider overlap — does not prove common ownership.'
              : 'Dedicated/custom MX exchanger overlap.',
          });
        }
      }
    }
  }

  // 4. Shared TLS SAN across 2+ domains
  for (const [sanHost, domIds] of sanToDomains.entries()) {
    const uniqueDoms = [...new Set(domIds)];
    if (uniqueDoms.length >= 2) {
      for (let i = 0; i < uniqueDoms.length; i++) {
        for (let j = i + 1; j < uniqueDoms.length; j++) {
          addEdge({
            source: uniqueDoms[i],
            target: uniqueDoms[j],
            relationshipType: 'shares_tls_san',
            label: 'Shared TLS SAN',
            evidence: `Both domains serve TLS certificates listing SAN "${sanHost}".`,
            dataSource: 'Cross-Target TLS Correlation',
            explanation: 'Shared Subject Alternative Name inside live X.509 certificates indicates co-provisioned TLS infrastructure.',
            verificationStatus: 'verified',
            sourceReliability: 95,
            evidenceDirectness: 85,
            rationale: 'Live cryptographic TLS SAN overlap.',
          });
        }
      }
    }
  }

  // 5. Email local-part to Username lexical match (Explicitly low & unconfirmed)
  const emailNodes = [...nodeMap.values()].filter((n) => n.type === 'email');
  const usernameNodes = [...nodeMap.values()].filter((n) => n.type === 'username');
  for (const en of emailNodes) {
    const localPart = en.normalizedValue.split('@')[0]?.split('+')[0];
    if (!localPart) continue;
    for (const un of usernameNodes) {
      if (un.normalizedValue === localPart) {
        addEdge({
          source: en.id,
          target: un.id,
          relationshipType: 'shares_local_part',
          label: 'Local-Part Match (Unconfirmed)',
          evidence: `Email local-part "${localPart}" matches searched username "${un.normalizedValue}".`,
          dataSource: 'OSINTX Lexical Matcher',
          explanation: 'Lexical string overlap only. Email local-parts frequently match unrelated handles globally; requires independent proof.',
          verificationStatus: 'unconfirmed',
          sourceReliability: 60,
          evidenceDirectness: 32,
          rationale: 'String-only local-part match without verification (capped unconfirmed weight=48%).',
        });
      }
    }
  }

  const nodes = [...nodeMap.values()];
  const edges = [...edgeMap.values()];
  const indicators = [...indicatorMap.values()];
  const sources = [...sourceMap.values()];

  const verifiedEdges = edges.filter((e) => e.verificationStatus === 'verified').length;
  const corroboratedEdges = edges.filter((e) => e.verificationStatus === 'corroborated').length;
  const unconfirmedEdges = edges.filter((e) => e.verificationStatus === 'unconfirmed').length;

  const avgEdgeConfidence =
    edges.length > 0
      ? Math.round(edges.reduce((acc, e) => acc + e.confidenceScore, 0) / edges.length)
      : investigations.length > 0
      ? Math.round(investigations.reduce((acc, i) => acc + i.confidenceScore, 0) / investigations.length)
      : 0;

  // Network Security Risk strictly reflects observed technical/phishing/abuse risk (NOT edge count or multi-platform presence)
  const riskIndicators = indicators.filter((ind) => ind.scoreImpact > 0);
  const rawRiskSum = riskIndicators.reduce((acc, ind) => acc + ind.scoreImpact, 0);
  const maxIndividualInvRisk = investigations.reduce((acc, i) => Math.max(acc, i.riskScore), 0);
  const networkRiskScore = Math.min(100, Math.max(maxIndividualInvRisk, Math.round(rawRiskSum * 0.85)));
  const networkRiskLevel = scoreToRiskLevel(networkRiskScore);

  const metrics: CorrelationMetrics = {
    totalNodes: nodes.length,
    totalEdges: edges.length,
    verifiedEdges,
    corroboratedEdges,
    unconfirmedEdges,
    correlationConfidenceScore: avgEdgeConfidence,
    networkRiskScore,
    networkRiskLevel,
  };

  const missingInformation = [...missingSet];
  const limitations = [
    'Public OSINT only: OSINTX never accesses private accounts, authenticated APIs without server configuration, or non-public WHOIS contacts.',
    'Shared handles and commodity cloud/CDN/mail infrastructure (e.g. Cloudflare, Google Workspace) do not independently prove common ownership or identity.',
    'Gated social platforms (such as Facebook login walls or unauthenticated Reddit datacenter blocks) remain marked Unverified when public verification is blocked.',
  ];

  const conclusion =
    `Correlated ${investigations.length} public investigation(s) across ${nodes.length} unique entities and ${edges.length} evidence-backed relationships ` +
    `(${verifiedEdges} verified, ${corroboratedEdges} corroborated, ${unconfirmedEdges} unconfirmed hypotheses). ` +
    `Average relationship confidence is ${avgEdgeConfidence}% while independent security risk posture is ${networkRiskLevel.toUpperCase()} (${networkRiskScore}/100).`;

  const emptyAi = params.previousGraph?.aiAnalysis || {
    status: 'unavailable' as const,
    model: null,
    generatedAt: null,
    error: null,
    executiveSummary: '',
    keyFindings: [],
    relationshipAnalysis: [],
    suspiciousPatterns: [],
    missingInformation: [],
    conflictingEvidence: [],
    recommendations: [],
  };

  const result: CorrelationGraphResult = {
    id: graphId,
    objective: params.objective,
    createdAt,
    updatedAt: now,
    seeds: params.seeds,
    investigations,
    nodes,
    edges,
    indicators,
    sources,
    conflicts,
    missingInformation,
    limitations,
    metrics,
    conclusion,
    aiAnalysis: emptyAi,
    disclaimer: CORRELATION_DISCLAIMER,
  };

  saveStoredCorrelation(result);
  return result;
}
