import crypto from 'node:crypto';
import type {
  CorrelationGraphResult,
  EvidenceItem,
  GeospatialObservation,
  InvestigationResult,
  InvestigationTimelineEvent,
  SourceReliabilityTier,
} from '../../src/types/osint.ts';

function computeEvidenceId(seed: string): { id: string; contentHash: string } {
  const hash = crypto.createHash('sha256').update(seed).digest('hex');
  return {
    id: `EV-${hash.slice(0, 10).toUpperCase()}`,
    contentHash: hash,
  };
}

function inferReliability(sourceName: string): SourceReliabilityTier {
  const lower = sourceName.toLowerCase();
  if (lower.includes('rdap') || lower.includes('dns') || lower.includes('tls') || lower.includes('iana')) {
    return 'authoritative';
  }
  if (lower.includes('api') || lower.includes('github') || lower.includes('ipwho') || lower.includes('crt.sh')) {
    return 'official_api';
  }
  if (lower.includes('openphish') || lower.includes('kickbox') || lower.includes('gravatar') || lower.includes('wayback')) {
    return 'community_feed';
  }
  if (lower.includes('maigret') || lower.includes('sherlock') || lower.includes('http') || lower.includes('embed')) {
    return 'public_html';
  }
  return 'derived';
}

export function buildEvidenceBundle(params: {
  investigations: InvestigationResult[];
  graphs: CorrelationGraphResult[];
}): {
  evidence: EvidenceItem[];
  timeline: InvestigationTimelineEvent[];
  geoObservations: GeospatialObservation[];
} {
  const { investigations, graphs } = params;
  const evidenceMap = new Map<string, EvidenceItem>();
  const timelineMap = new Map<string, InvestigationTimelineEvent>();
  const geoMap = new Map<string, GeospatialObservation>();

  const pushEvidence = (item: Omit<EvidenceItem, 'id' | 'contentHash'>) => {
    const seed = `${item.indicatorType}|${item.indicator}|${item.source}|${item.summary}|${item.rawExcerpt}`;
    const { id, contentHash } = computeEvidenceId(seed);
    if (!evidenceMap.has(id)) {
      evidenceMap.set(id, { id, contentHash, ...item });
    }
    return id;
  };

  const pushTimeline = (evt: Omit<InvestigationTimelineEvent, 'id'>) => {
    if (!evt.timestamp || Number.isNaN(new Date(evt.timestamp).getTime())) return;
    const hash = crypto
      .createHash('sha256')
      .update(`${evt.eventKind}|${evt.timestamp}|${evt.indicator}|${evt.title}|${evt.source}`)
      .digest('hex')
      .slice(0, 12);
    const id = `TL-${hash}`;
    if (!timelineMap.has(id)) {
      timelineMap.set(id, { id, ...evt });
    }
  };

  for (const inv of investigations) {
    const collectedAt = inv.executedAt;

    pushTimeline({
      timestamp: collectedAt,
      eventKind: 'collected_at',
      title: `Executed ${inv.targetType.toUpperCase()} Investigation`,
      detail: inv.summary,
      indicator: inv.normalizedTarget,
      indicatorType: inv.targetType,
      source: 'OSINTX Collector',
      confidenceScore: inv.confidenceScore,
    });

    // Indicators as normalized evidence
    for (const ind of inv.indicators) {
      pushEvidence({
        investigationId: inv.id,
        indicator: inv.normalizedTarget,
        indicatorType: inv.targetType,
        source: ind.source,
        sourceUrl: null,
        category: ind.category,
        reliability: inferReliability(ind.source),
        verificationStatus: inv.dataMode === 'sample' ? 'unverified' : 'verified',
        confidenceScore: inv.confidenceScore,
        collectedAt,
        observedEventAt: null,
        summary: `${ind.title}: ${ind.description}`,
        rawExcerpt: ind.evidence,
      });
    }

    // Module-specific deep evidence, timeline, and geospatial items
    if (inv.module.type === 'domain') {
      const d = inv.module.data;
      if (d.dns.a.length > 0 || d.dns.mx.length > 0 || d.dns.ns.length > 0) {
        pushEvidence({
          investigationId: inv.id,
          indicator: d.domain,
          indicatorType: 'dns',
          source: 'Public DNS Resolver',
          sourceUrl: null,
          category: 'DNS Records',
          reliability: 'authoritative',
          verificationStatus: 'verified',
          confidenceScore: 95,
          collectedAt,
          observedEventAt: null,
          summary: `DNS resolves A=[${d.dns.a.join(', ')}], NS=[${d.dns.ns.join(', ')}], MX=[${d.dns.mx
            .map((m) => m.exchange)
            .join(', ')}]`,
          rawExcerpt: `SPF=${d.dns.spfRecord || 'none'} | DMARC=${d.dns.dmarcRecord || 'none'}`,
        });
      }

      if (d.rdap.available) {
        pushEvidence({
          investigationId: inv.id,
          indicator: d.domain,
          indicatorType: 'domain',
          source: 'Authoritative RDAP Registry',
          sourceUrl: null,
          category: 'Domain Registration',
          reliability: 'authoritative',
          verificationStatus: 'verified',
          confidenceScore: 95,
          collectedAt,
          observedEventAt: d.rdap.createdDate,
          summary: `Registrar: ${d.rdap.registrar || 'Not disclosed'} · Age: ${d.rdap.ageDays ?? 'Unknown'}d`,
          rawExcerpt: `Created=${d.rdap.createdDate || 'n/a'} | Updated=${d.rdap.updatedDate || 'n/a'} | Expiry=${
            d.rdap.expiryDate || 'n/a'
          }`,
        });

        if (d.rdap.createdDate) {
          pushTimeline({
            timestamp: d.rdap.createdDate,
            eventKind: 'event_time',
            title: `Domain Registered (${d.domain})`,
            detail: `Registrar: ${d.rdap.registrar || 'Undisclosed'} (RDAP registration record).`,
            indicator: d.domain,
            indicatorType: 'domain',
            source: 'Authoritative RDAP Registry',
            confidenceScore: 95,
          });
        }
        if (d.rdap.updatedDate) {
          pushTimeline({
            timestamp: d.rdap.updatedDate,
            eventKind: 'profile_change',
            title: `Domain RDAP Record Updated (${d.domain})`,
            detail: `Last registry modification timestamp recorded by RDAP.`,
            indicator: d.domain,
            indicatorType: 'domain',
            source: 'Authoritative RDAP Registry',
            confidenceScore: 90,
          });
        }
      }

      if (d.ssl.available) {
        pushEvidence({
          investigationId: inv.id,
          indicator: d.ssl.subjectCN || d.domain,
          indicatorType: 'certificate',
          source: 'TLS X.509 Direct Handshake',
          sourceUrl: null,
          category: 'Transport Security',
          reliability: 'authoritative',
          verificationStatus: 'verified',
          confidenceScore: 96,
          collectedAt,
          observedEventAt: d.ssl.validFrom,
          summary: `TLS Cert issued by ${d.ssl.issuer || 'Unknown'} (${d.ssl.sanCount} SANs)`,
          rawExcerpt: `CN=${d.ssl.subjectCN} | Valid=${d.ssl.validFrom}..${d.ssl.validTo} | SANs=${d.ssl.sanSample.join(', ')}`,
        });

        if (d.ssl.validFrom) {
          pushTimeline({
            timestamp: d.ssl.validFrom,
            eventKind: 'event_time',
            title: `Active TLS Certificate Issued (${d.domain})`,
            detail: `Issued by ${d.ssl.issuer || 'Unknown CA'} for ${d.ssl.subjectCN || d.domain}.`,
            indicator: d.domain,
            indicatorType: 'certificate',
            source: 'TLS X.509 Handshake',
            confidenceScore: 95,
          });
        }
      }

      if (d.ctLogs?.available && d.ctLogs.recentCertificates.length > 0) {
        pushEvidence({
          investigationId: inv.id,
          indicator: d.domain,
          indicatorType: 'certificate',
          source: 'crt.sh Certificate Transparency',
          sourceUrl: `https://crt.sh/?q=${encodeURIComponent(`%.${d.domain}`)}`,
          category: 'CT & Subdomains',
          reliability: 'official_api',
          verificationStatus: 'corroborated',
          confidenceScore: 88,
          collectedAt,
          observedEventAt: d.ctLogs.recentCertificates[0]?.notBefore || null,
          summary: `crt.sh observed ${d.ctLogs.uniqueSubdomains.length} unique subdomain(s) across CT logs.`,
          rawExcerpt: `Subdomains sample: ${d.ctLogs.uniqueSubdomains.slice(0, 10).join(', ')}`,
        });

        const oldestCt = d.ctLogs.recentCertificates[d.ctLogs.recentCertificates.length - 1];
        if (oldestCt?.notBefore) {
          pushTimeline({
            timestamp: oldestCt.notBefore,
            eventKind: 'first_observed',
            title: `CT Log Certificate Observed (${oldestCt.commonName})`,
            detail: `Issued by ${oldestCt.issuerName} in public Certificate Transparency logs.`,
            indicator: oldestCt.commonName,
            indicatorType: 'certificate',
            source: 'crt.sh Certificate Transparency',
            confidenceScore: 85,
          });
        }
      }

      if (d.hostingSummary) {
        for (const host of d.hostingSummary) {
          if (typeof host.latitude === 'number' && typeof host.longitude === 'number') {
            const geoKey = `ip:${host.ip}`;
            if (!geoMap.has(geoKey)) {
              geoMap.set(geoKey, {
                id: `GEO-${host.ip.replace(/[^a-zA-Z0-9]/g, '_')}`,
                label: `${d.domain} (${host.ip})`,
                kind: 'infrastructure_host',
                latitude: host.latitude,
                longitude: host.longitude,
                uncertaintyKm: host.uncertaintyKm ?? 50,
                precisionLabel: host.city ? 'city' : 'country',
                country: host.country,
                region: null,
                city: host.city || null,
                asnOrContext: [host.asn, host.org].filter(Boolean).join(' · ') || null,
                source: 'DNS A Record + ipwho.is Hosting Geo',
                collectedAt,
                disclaimer: `Approximate hosting IP geolocation (~${host.uncertaintyKm ?? 50} km radius) for domain A record ${host.ip}.`,
              });
            }
          }
        }
      }
    } else if (inv.module.type === 'ip') {
      const ipData = inv.module.data;
      pushEvidence({
        investigationId: inv.id,
        indicator: ipData.ip,
        indicatorType: 'ip',
        source: ipData.geolocation.available ? 'ipwho.is & RDAP Registry' : 'RDAP / Classifier',
        sourceUrl: null,
        category: 'Network Attribution',
        reliability: 'official_api',
        verificationStatus: ipData.isPrivateOrReserved ? 'verified' : 'corroborated',
        confidenceScore: ipData.geolocation.available ? 88 : 75,
        collectedAt,
        observedEventAt: ipData.network.rdapRegisteredAt || null,
        summary: `${ipData.network.asn || 'No ASN'} (${ipData.network.org || ipData.classificationNote}) · PTR=${
          ipData.reverseDns.join(', ') || 'none'
        }`,
        rawExcerpt: `Location=${[ipData.geolocation.city, ipData.geolocation.region, ipData.geolocation.country]
          .filter(Boolean)
          .join(', ') || 'n/a'} (±${ipData.geolocation.uncertaintyKm ?? '?'}km) | CIDR=${ipData.network.cidr || 'n/a'}`,
      });

      if (ipData.network.rdapRegisteredAt) {
        pushTimeline({
          timestamp: ipData.network.rdapRegisteredAt,
          eventKind: 'event_time',
          title: `IP Netblock Registered (${ipData.network.networkName || ipData.ip})`,
          detail: `RIR RDAP netblock registration (${ipData.network.cidr || ipData.ip}).`,
          indicator: ipData.ip,
          indicatorType: 'ip',
          source: 'RDAP Regional Internet Registry',
          confidenceScore: 90,
        });
      }

      if (
        ipData.geolocation.available &&
        ipData.geolocation.latitude !== null &&
        ipData.geolocation.longitude !== null
      ) {
        const geoKey = `ip:${ipData.ip}`;
        if (!geoMap.has(geoKey)) {
          geoMap.set(geoKey, {
            id: `GEO-${ipData.ip.replace(/[^a-zA-Z0-9]/g, '_')}`,
            label: ipData.ip,
            kind: 'ip_geolocation',
            latitude: ipData.geolocation.latitude,
            longitude: ipData.geolocation.longitude,
            uncertaintyKm: ipData.geolocation.uncertaintyKm ?? 50,
            precisionLabel: ipData.geolocation.locationPrecision || 'city',
            country: ipData.geolocation.country,
            region: ipData.geolocation.region,
            city: ipData.geolocation.city,
            asnOrContext: [ipData.network.asn, ipData.network.org].filter(Boolean).join(' · ') || null,
            source: 'ipwho.is IP Geolocation',
            collectedAt,
            disclaimer:
              'Approximate network routing geolocation (~' +
              (ipData.geolocation.uncertaintyKm ?? 50) +
              ' km radius). Indicates ISP/hosting block, never exact physical premises.',
          });
        }
      }
    } else if (inv.module.type === 'url') {
      const u = inv.module.data;
      pushEvidence({
        investigationId: inv.id,
        indicator: u.submittedUrl,
        indicatorType: 'url',
        source: 'SSRF-Guarded HTTP & OpenPhish',
        sourceUrl: u.submittedUrl,
        category: 'URL Inspection',
        reliability: 'public_html',
        verificationStatus: u.httpInspection.reachable ? 'verified' : 'unverified',
        confidenceScore: u.httpInspection.reachable ? 92 : 60,
        collectedAt,
        observedEventAt: null,
        summary: `HTTP ${u.httpInspection.statusCode ?? 'unreachable'} · Redirects=${
          u.httpInspection.redirectCount
        } · OpenPhish=${u.threatIntel.urlhausStatus}${
          u.httpInspection.pageTitle ? ` · Title="${u.httpInspection.pageTitle}"` : ''
        }`,
        rawExcerpt: `Final=${u.finalUrl || u.submittedUrl} | SHA256=${u.httpInspection.contentSha256 || 'n/a'}`,
      });
    } else if (inv.module.type === 'email') {
      const e = inv.module.data;
      pushEvidence({
        investigationId: inv.id,
        indicator: e.email,
        indicatorType: 'email',
        source: 'DNS Mail Posture & Disposable Check',
        sourceUrl: null,
        category: 'Email Posture',
        reliability: 'authoritative',
        verificationStatus: 'verified',
        confidenceScore: 90,
        collectedAt,
        observedEventAt: null,
        summary: e.domainPostureSummary || `MX=${e.mailPosture.hasMx}, Disposable=${e.isDisposable}`,
        rawExcerpt: `SPF=${e.mailPosture.spfPolicy || 'none'} | DMARC=${e.mailPosture.dmarcPolicy || 'none'} | Gravatar=${String(
          e.publicGravatar.exists
        )}`,
      });
    } else if (inv.module.type === 'username') {
      const u = inv.module.data;
      for (const p of u.platforms) {
        if (p.status === 'found') {
          pushEvidence({
            investigationId: inv.id,
            indicator: `${p.platform}: @${p.username || u.normalizedUsername}`,
            indicatorType: 'profile',
            source: p.verification_method || p.platform,
            sourceUrl: p.profileUrl,
            category: 'Public Profile Match',
            reliability: p.provider === 'official_api' ? 'official_api' : 'public_html',
            verificationStatus: 'verified',
            confidenceScore: p.provider === 'official_api' ? 92 : 76,
            collectedAt: p.checkedAt || collectedAt,
            observedEventAt: p.createdAt,
            summary: `${p.platform} profile confirmed for @${p.username || u.normalizedUsername}${
              p.displayName ? ` (${p.displayName})` : ''
            }`,
            rawExcerpt: p.evidence,
          });

          if (p.createdAt) {
            pushTimeline({
              timestamp: p.createdAt,
              eventKind: 'event_time',
              title: `${p.platform} Account Created (@${p.username || u.normalizedUsername})`,
              detail: p.displayName ? `Display name: ${p.displayName}` : 'Public account creation timestamp.',
              indicator: p.profileUrl,
              indicatorType: 'profile',
              source: p.platform,
              confidenceScore: 88,
            });
          }
        } else if (p.status === 'restricted' || p.status === 'unverified') {
          pushEvidence({
            investigationId: inv.id,
            indicator: `${p.platform}: @${u.normalizedUsername}`,
            indicatorType: 'profile',
            source: p.platform,
            sourceUrl: p.profileUrl,
            category: 'Access-Restricted Platform Check',
            reliability: 'public_html',
            verificationStatus: 'unverified',
            confidenceScore: 25,
            collectedAt: p.checkedAt || collectedAt,
            observedEventAt: null,
            summary: `${p.platform} returned ${p.status.toUpperCase()} — cannot confirm existence without login.`,
            rawExcerpt: p.evidence,
          });
        }
      }
    }
  }

  // Incorporate Correlation Graph verified/corroborated edges + IP geo metadata
  for (const graph of graphs) {
    for (const node of graph.nodes) {
      if (
        node.type === 'ip' &&
        typeof node.metadata.latitude === 'number' &&
        typeof node.metadata.longitude === 'number'
      ) {
        const geoKey = `ip:${node.normalizedValue}`;
        if (!geoMap.has(geoKey)) {
          geoMap.set(geoKey, {
            id: `GEO-${node.normalizedValue.replace(/[^a-zA-Z0-9]/g, '_')}`,
            label: node.label,
            kind: 'ip_geolocation',
            latitude: node.metadata.latitude,
            longitude: node.metadata.longitude,
            uncertaintyKm: 50,
            precisionLabel: 'city/region',
            country: typeof node.metadata.country === 'string' ? node.metadata.country : null,
            region: typeof node.metadata.region === 'string' ? node.metadata.region : null,
            city: typeof node.metadata.city === 'string' ? node.metadata.city : null,
            asnOrContext: typeof node.metadata.asn === 'string' ? node.metadata.asn : null,
            source: node.sources.join(', ') || 'Correlation IP Telemetry',
            collectedAt: node.firstSeenAt,
            disclaimer: 'Approximate IP network geolocation from correlation graph telemetry (~50 km uncertainty).',
          });
        }
      }
    }

    for (const edge of graph.edges) {
      const srcNode = graph.nodes.find((n) => n.id === edge.source);
      const tgtNode = graph.nodes.find((n) => n.id === edge.target);
      const pairLabel = `${srcNode?.label || edge.source} → ${tgtNode?.label || edge.target}`;

      pushEvidence({
        investigationId: graph.id,
        indicator: pairLabel,
        indicatorType: 'relationship',
        source: edge.dataSource,
        sourceUrl: null,
        category: `Relationship: ${edge.label}`,
        reliability: inferReliability(edge.dataSource),
        verificationStatus: edge.verificationStatus === 'unconfirmed' ? 'unverified' : edge.verificationStatus,
        confidenceScore: edge.confidenceScore,
        collectedAt: edge.timestamp,
        observedEventAt: edge.timestamp,
        summary: edge.explanation,
        rawExcerpt: edge.evidence,
      });

      if (edge.verificationStatus !== 'unconfirmed') {
        pushTimeline({
          timestamp: edge.timestamp,
          eventKind: 'relationship_established',
          title: `Relationship Established: ${pairLabel}`,
          detail: `${edge.label} (${edge.confidenceScore}% conf) — ${edge.evidence}`,
          indicator: pairLabel,
          indicatorType: 'relationship',
          source: edge.dataSource,
          confidenceScore: edge.confidenceScore,
        });
      }
    }
  }

  const evidence = [...evidenceMap.values()].sort(
    (a, b) => b.confidenceScore - a.confidenceScore || b.collectedAt.localeCompare(a.collectedAt)
  );
  const timeline = [...timelineMap.values()].sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  const geoObservations = [...geoMap.values()];

  return { evidence, timeline, geoObservations };
}
