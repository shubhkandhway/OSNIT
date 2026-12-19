import crypto from 'node:crypto';
import type {
  DataMode,
  IntelligenceIndicator,
  InvestigationResult,
  ModulePayload,
  RiskLevel,
  SourceReference,
  TargetType,
  TimelineEntry,
  UsernameModuleData,
} from '../../src/types/osint.ts';
import { checkOpenPhishFeed } from './threatFeed.ts';

const SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
]);

const IMPERSONATION_KEYWORDS = [
  'official',
  'support',
  'helpdesk',
  'service',
  'security',
  'admin',
  'verify',
  'airdrop',
  'wallet',
  'claim',
  'recovery',
];

async function evaluateUsernameSignals(u: UsernameModuleData): Promise<IntelligenceIndicator[]> {
  const indicators: IntelligenceIndicator[] = [];
  const foundPlatforms = u.platforms.filter((p) => p.status === 'found');

  // 1. Cross-platform presence observation (strictly 0 risk impact — multi-platform existence is normal)
  if (foundPlatforms.length > 0) {
    const distinctNames = [
      ...new Set(
        foundPlatforms
          .map((p) => p.displayName?.trim().toLowerCase())
          .filter((n): n is string => Boolean(n && n !== u.normalizedUsername.toLowerCase()))
      ),
    ];

    indicators.push({
      id: 'username-public-footprint',
      title: `Verified Public Footprint Across ${foundPlatforms.length} Platform(s)`,
      severity: 'informational',
      category: 'Public Attribution',
      description:
        'Public profiles confirmed across multiple platforms. Multi-platform presence alone is normal and contributes 0 risk points.',
      evidence: `Found on: ${foundPlatforms.map((p) => p.platform).join(', ')}${
        distinctNames.length > 1 ? ` · Observed display names: ${distinctNames.slice(0, 4).join(' / ')}` : ''
      }`,
      source: 'Multi-Platform Public Discovery',
      scoreImpact: 0,
    });
  }

  // 2. Inspect public bio/profile URLs for phishing feeds or obfuscated redirectors
  const linkOccurrences: Array<{ platform: string; url: string }> = [];
  for (const p of foundPlatforms) {
    for (const url of p.extractedLinks) {
      linkOccurrences.push({ platform: p.platform, url });
    }
  }

  const seenUrls = new Set<string>();
  for (const item of linkOccurrences) {
    if (seenUrls.has(item.url)) continue;
    seenUrls.add(item.url);

    let parsed: URL;
    try {
      parsed = new URL(item.url);
    } catch {
      continue;
    }

    const host = parsed.hostname.toLowerCase();
    const phish = await checkOpenPhishFeed(item.url, host);
    if (phish.status === 'listed') {
      indicators.push({
        id: `username-bio-phish-${seenUrls.size}`,
        title: `Phishing Link Detected in ${item.platform} Profile`,
        severity: 'critical',
        category: 'Malicious Bio Link',
        description: 'A public link published in the profile bio/website matched an active OpenPhish phishing feed.',
        evidence: `${item.platform}: ${item.url} (${phish.matchType})`,
        source: 'OpenPhish Community Phishing Feed',
        scoreImpact: 70,
      });
    } else if (SHORTENER_HOSTS.has(host) || host.includes('xn--') || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
      indicators.push({
        id: `username-bio-obfuscated-${seenUrls.size}`,
        title: `Obfuscated or Shortened Bio URL on ${item.platform}`,
        severity: 'medium',
        category: 'Suspicious Bio Link',
        description:
          'Profile bio contains a URL shortener, punycode host, or IP-literal link that obscures the final destination.',
        evidence: `${item.platform}: ${item.url}`,
        source: `${item.platform} Public Profile`,
        scoreImpact: 20,
      });
    }
  }

  // 3. Evidence-based Impersonation Indicators
  const lowerHandle = u.normalizedUsername.toLowerCase();
  const matchedKeywords = IMPERSONATION_KEYWORDS.filter((kw) => lowerHandle.includes(kw));

  const recentAccounts = foundPlatforms.filter((p) => {
    if (!p.createdAt) return false;
    const ageDays = (Date.now() - new Date(p.createdAt).getTime()) / 86_400_000;
    return Number.isFinite(ageDays) && ageDays >= 0 && ageDays < 30;
  });

  if (matchedKeywords.length > 0 && recentAccounts.length > 0) {
    indicators.push({
      id: 'username-impersonation-new-official',
      title: 'Potential Impersonation: Official/Support Handle Created < 30 Days Ago',
      severity: 'high',
      category: 'Impersonation Signal',
      description:
        'Username contains high-impersonation authority keywords and correlates with a newly registered public account.',
      evidence: `Keywords [${matchedKeywords.join(', ')}] · Newly created on ${recentAccounts
        .map((r) => `${r.platform} (${r.createdAt?.slice(0, 10)})`)
        .join(', ')}`,
      source: 'Account Age & Lexical Correlation',
      scoreImpact: 35,
    });
  } else if (matchedKeywords.length > 0 && foundPlatforms.length > 0) {
    indicators.push({
      id: 'username-authority-keyword-review',
      title: 'Authority / Brand-Support Keyword in Handle',
      severity: 'low',
      category: 'Impersonation Review',
      description:
        'Handle includes support, official, or financial keywords often targeted by impersonators; verify against the organization’s official domain.',
      evidence: `Matched keyword(s): ${matchedKeywords.join(', ')}`,
      source: 'Lexical Handle Review',
      scoreImpact: 10,
    });
  }

  const distinctDisplayNames = [
    ...new Set(
      foundPlatforms
        .map((p) => p.displayName?.trim().toLowerCase())
        .filter((n): n is string => Boolean(n && n !== lowerHandle))
    ),
  ];

  if (distinctDisplayNames.length >= 3) {
    indicators.push({
      id: 'username-display-name-divergence',
      title: 'Divergent Display Names Across Verified Profiles',
      severity: 'informational',
      category: 'Identity Coherence',
      description:
        'Multiple distinct display names share this handle across platforms, suggesting possible handle collision among unrelated users rather than a single actor.',
      evidence: `Observed names: ${distinctDisplayNames.slice(0, 4).join(', ')}`,
      source: 'Cross-Profile Name Comparison',
      scoreImpact: 0,
    });
  }

  return indicators;
}

function computeRiskLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  if (score > 0) return 'low';
  return 'informational';
}

const RESPONSIBLE_USE_DISCLAIMER =
  'OSINTX collects exclusively publicly accessible metadata and permitted public API responses. Findings indicate observable posture and public associations only; verify critical security decisions with direct organizational confirmation.';

export async function correlateInvestigation(params: {
  target: string;
  normalizedTarget: string;
  targetType: TargetType;
  module: ModulePayload;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}): Promise<InvestigationResult> {
  const { target, normalizedTarget, targetType, module, sources, timeline } = params;
  const indicators: IntelligenceIndicator[] = [];

  if (module.type === 'domain') {
    const d = module.data;
    if (d.dns.a.length === 0 && d.dns.aaaa.length === 0 && d.dns.mx.length === 0) {
      indicators.push({
        id: 'domain-no-dns',
        title: 'No Active A/AAAA/MX DNS Records',
        severity: 'medium',
        category: 'Infrastructure',
        description: 'The domain does not currently resolve to any IPv4, IPv6, or Mail Exchange addresses.',
        evidence: 'A=0, AAAA=0, MX=0',
        source: 'Public DNS Resolver',
        scoreImpact: 20,
      });
    }
    if (!d.dns.spfRecord) {
      indicators.push({
        id: 'domain-missing-spf',
        title: 'Missing SPF Mail Authentication Record',
        severity: 'low',
        category: 'Email Spoofing Posture',
        description: 'No v=spf1 TXT record found, which weakens protection against unauthorized sender spoofing.',
        evidence: 'TXT records lack v=spf1 policy',
        source: 'Public DNS Resolver',
        scoreImpact: 12,
      });
    }
    if (!d.dns.dmarcRecord) {
      indicators.push({
        id: 'domain-missing-dmarc',
        title: 'Missing DMARC Policy (_dmarc)',
        severity: 'low',
        category: 'Email Spoofing Posture',
        description: 'No _dmarc TXT policy detected to enforce alignment or reporting on spoofed emails.',
        evidence: `_dmarc.${d.domain} returned no v=DMARC1 record`,
        source: 'Public DNS Resolver',
        scoreImpact: 13,
      });
    }
    if (d.rdap.available && d.rdap.ageDays !== null && d.rdap.ageDays < 30) {
      indicators.push({
        id: 'domain-newly-registered',
        title: 'Newly Registered Domain (< 30 Days)',
        severity: 'high',
        category: 'Domain Lifecycle',
        description: 'Recently registered domains carry elevated phishing or campaign staging probability.',
        evidence: `Domain age: ${d.rdap.ageDays} days (registered ${d.rdap.createdDate?.slice(0, 10) || 'recently'})`,
        source: 'RDAP Registration Directory',
        scoreImpact: 35,
      });
    }
    if (d.ssl.available) {
      if (d.ssl.isExpired) {
        indicators.push({
          id: 'domain-ssl-expired',
          title: 'Expired TLS/SSL Certificate',
          severity: 'high',
          category: 'Transport Security',
          description: 'The server presented an expired X.509 certificate on port 443.',
          evidence: `Expired on ${d.ssl.validTo?.slice(0, 10) || 'unknown date'}`,
          source: 'TLS X.509 Certificate Handshake',
          scoreImpact: 30,
        });
      } else if (d.ssl.daysRemaining !== null && d.ssl.daysRemaining < 14) {
        indicators.push({
          id: 'domain-ssl-expiring',
          title: 'TLS Certificate Expiring Within 14 Days',
          severity: 'medium',
          category: 'Transport Security',
          description: 'Certificate renewal is imminent and may disrupt encrypted sessions if unaddressed.',
          evidence: `${d.ssl.daysRemaining} days remaining`,
          source: 'TLS X.509 Certificate Handshake',
          scoreImpact: 15,
        });
      }
      if (d.ssl.isSelfSigned) {
        indicators.push({
          id: 'domain-ssl-self-signed',
          title: 'Self-Signed TLS Certificate',
          severity: 'medium',
          category: 'Transport Security',
          description: 'Certificate issuer matches subject, indicating absence of a trusted public CA.',
          evidence: `Subject & Issuer: ${d.ssl.issuer || d.ssl.subjectCN || 'Self-signed'}`,
          source: 'TLS X.509 Certificate Handshake',
          scoreImpact: 25,
        });
      }
    }
    if (d.reputation.virusTotalAvailable && (d.reputation.maliciousCount ?? 0) > 0) {
      indicators.push({
        id: 'domain-vt-malicious',
        title: 'VirusTotal Engine Detections',
        severity: (d.reputation.maliciousCount ?? 0) >= 3 ? 'critical' : 'high',
        category: 'Threat Reputation',
        description: 'Security vendors flagged this domain for malicious or phishing activity.',
        evidence: `${d.reputation.maliciousCount} malicious, ${d.reputation.suspiciousCount ?? 0} suspicious`,
        source: 'VirusTotal Domain API v3',
        scoreImpact: Math.min(60, (d.reputation.maliciousCount ?? 0) * 15),
      });
    }
  } else if (module.type === 'ip') {
    const ipData = module.data;
    if (ipData.isPrivateOrReserved) {
      indicators.push({
        id: 'ip-non-public',
        title: 'Non-Routable / Private IP Range',
        severity: 'informational',
        category: 'Network Scope',
        description: 'Target belongs to reserved, loopback, or private address space and cannot be geolocated publicly.',
        evidence: ipData.classificationNote,
        source: 'IANA Special-Purpose Registry Classifier',
        scoreImpact: 0,
      });
    } else {
      if (ipData.reverseDns.length === 0) {
        indicators.push({
          id: 'ip-no-ptr',
          title: 'No Reverse DNS (PTR) Record',
          severity: 'low',
          category: 'DNS Hygiene',
          description: 'The IP address lacks a published PTR hostname, common for transient hosts or residential ranges.',
          evidence: 'PTR query returned 0 hostnames',
          source: 'Public Reverse DNS (PTR)',
          scoreImpact: 10,
        });
      }
      if (!ipData.network.abuseContact) {
        indicators.push({
          id: 'ip-no-abuse-contact',
          title: 'Abuse Contact Not Listed in RDAP Summary',
          severity: 'informational',
          category: 'Governance',
          description: 'Primary RDAP entity array did not expose an inline abuse email contact.',
          evidence: 'RDAP abuse vcard email absent',
          source: 'RDAP Regional Internet Registry',
          scoreImpact: 5,
        });
      }
      if (ipData.reputation.abuseIpDbAvailable && (ipData.reputation.abuseConfidenceScore ?? 0) >= 25) {
        const score = ipData.reputation.abuseConfidenceScore ?? 0;
        indicators.push({
          id: 'ip-abuseipdb-flagged',
          title: 'Elevated AbuseIPDB Confidence Score',
          severity: score >= 75 ? 'critical' : score >= 50 ? 'high' : 'medium',
          category: 'Abuse Reputation',
          description: 'Public abuse telemetry reports suspicious scanning, brute-force, or spam activity from this IP.',
          evidence: `${score}% abuse confidence (${ipData.reputation.totalReports ?? 0} reports)`,
          source: 'AbuseIPDB v2',
          scoreImpact: Math.round(score * 0.7),
        });
      }
    }
  } else if (module.type === 'url') {
    const u = module.data;
    if (u.threatIntel.urlhausStatus === 'listed') {
      indicators.push({
        id: 'url-urlhaus-listed',
        title: 'Listed in OpenPhish Active Phishing Feed',
        severity: 'critical',
        category: 'Threat Intelligence',
        description: 'OpenPhish actively tracks this URL or host in verified phishing feeds.',
        evidence: `${u.threatIntel.urlhausThreat || 'Listed'} (${u.threatIntel.urlhausTags.join(', ') || 'phishing'})`,
        source: 'OpenPhish Community Phishing Feed',
        scoreImpact: 75,
      });
    }
    if (u.threatIntel.virusTotalAvailable && (u.threatIntel.vtMalicious ?? 0) > 0) {
      indicators.push({
        id: 'url-vt-malicious',
        title: 'VirusTotal URL Detections',
        severity: 'critical',
        category: 'Multi-Engine Reputation',
        description: 'Multiple threat engines flagged this URL as malicious.',
        evidence: `${u.threatIntel.vtMalicious} malicious detections`,
        source: 'VirusTotal URL API v3',
        scoreImpact: 60,
      });
    }
    if (u.lexicalSignals.usesIpLiteral) {
      indicators.push({
        id: 'url-ip-literal',
        title: 'Direct IP Address Hostname in URL',
        severity: 'medium',
        category: 'Lexical Signal',
        description: 'Legitimate web services rarely instruct users to visit raw IP-based URLs.',
        evidence: `Hostname: ${u.hostname}`,
        source: 'Lexical Analyzer',
        scoreImpact: 25,
      });
    }
    if (u.lexicalSignals.usesPunycode) {
      indicators.push({
        id: 'url-punycode',
        title: 'Internationalized Punycode Domain (xn--)',
        severity: 'medium',
        category: 'Homograph Risk',
        description: 'Punycode domains can be used in lookalike homograph phishing attacks; verify brand ownership.',
        evidence: `Hostname contains xn-- (${u.hostname})`,
        source: 'Lexical Analyzer',
        scoreImpact: 25,
      });
    }
    if (u.lexicalSignals.hasAtSymbol) {
      indicators.push({
        id: 'url-at-symbol',
        title: 'Embedded @ Authority Obfuscation',
        severity: 'high',
        category: 'Deceptive Structure',
        description: 'URLs containing @ can mask the true destination host in browser address bars.',
        evidence: 'Detected @ character in URL authority/path',
        source: 'Lexical Analyzer',
        scoreImpact: 35,
      });
    }
    if (u.lexicalSignals.isShortener) {
      indicators.push({
        id: 'url-shortener',
        title: 'URL Shortener Redirector',
        severity: 'low',
        category: 'Obfuscation',
        description: 'Shortened URLs obscure the final landing domain prior to resolution.',
        evidence: `Shortener host: ${u.hostname}`,
        source: 'Lexical Analyzer',
        scoreImpact: 15,
      });
    }
    if (u.protocol === 'http') {
      indicators.push({
        id: 'url-plaintext-http',
        title: 'Unencrypted HTTP Scheme',
        severity: 'medium',
        category: 'Transport Security',
        description: 'Target uses plaintext HTTP rather than TLS-encrypted HTTPS.',
        evidence: `Protocol: ${u.protocol}`,
        source: 'Lexical Analyzer',
        scoreImpact: 20,
      });
    }
    if (u.hostSslValid === false) {
      indicators.push({
        id: 'url-invalid-ssl',
        title: 'Untrusted or Invalid TLS Certificate',
        severity: 'high',
        category: 'Transport Security',
        description: 'Strict TLS certificate chain verification failed for the URL host.',
        evidence: `TLS verification failed for ${u.hostname}`,
        source: 'TLS Chain Verifier',
        scoreImpact: 30,
      });
    }
  } else if (module.type === 'email') {
    const e = module.data;
    if (e.isDisposable) {
      indicators.push({
        id: 'email-disposable',
        title: 'Disposable / Temporary Email Domain',
        severity: 'high',
        category: 'Identity Integrity',
        description: 'The domain belongs to a known throwaway inbox service commonly abused for low-trust signups.',
        evidence: `Matched by ${e.disposableSource || 'disposable domain registry'}`,
        source: e.disposableSource || 'Disposable Registry',
        scoreImpact: 45,
      });
    }
    if (!e.mailPosture.hasMx) {
      indicators.push({
        id: 'email-no-mx',
        title: 'Domain Lacks Mail Exchange (MX) Records',
        severity: 'high',
        category: 'Deliverability',
        description: 'Without MX records, the domain cannot reliably receive standard SMTP email.',
        evidence: `0 MX records for ${e.domain}`,
        source: 'Public DNS Mail Posture',
        scoreImpact: 35,
      });
    }
    if (e.isRoleAccount) {
      indicators.push({
        id: 'email-role-account',
        title: 'Role-Based Mailbox Prefix',
        severity: 'low',
        category: 'Account Classification',
        description: 'Address targets a shared organizational function rather than an individual person.',
        evidence: `Prefix: ${e.localPart}`,
        source: 'RFC Structural Analyzer',
        scoreImpact: 10,
      });
    }
    if (e.mailPosture.domainResolves && (!e.mailPosture.hasSpf || !e.mailPosture.hasDmarc)) {
      indicators.push({
        id: 'email-weak-auth',
        title: 'Incomplete Domain SPF / DMARC Posture',
        severity: 'low',
        category: 'Spoofing Defense',
        description: 'Sender domain lacks either SPF or DMARC enforcement records.',
        evidence: `SPF=${e.mailPosture.hasSpf ? 'present' : 'missing'}, DMARC=${e.mailPosture.hasDmarc ? 'present' : 'missing'}`,
        source: 'Public DNS Mail Posture',
        scoreImpact: 12,
      });
    }
  } else if (module.type === 'username') {
    const usernameIndicators = await evaluateUsernameSignals(module.data);
    indicators.push(...usernameIndicators);
  }

  const rawRisk = indicators.reduce((sum, ind) => sum + ind.scoreImpact, 0);
  const riskScore = Math.min(100, Math.max(0, rawRisk));
  const riskLevel = computeRiskLevel(riskScore);

  const consideredSources = sources.filter((s) => s.status !== 'skipped');
  const liveSources = consideredSources.filter((s) => s.status === 'live');
  const unavailableSources = consideredSources.filter((s) => s.status === 'unavailable');

  const confidenceScore =
    consideredSources.length > 0
      ? Math.round((liveSources.length / consideredSources.length) * 100)
      : 0;

  const dataMode: DataMode =
    unavailableSources.length === 0 ? 'live' : 'partial';

  let summary = '';
  if (indicators.length === 0) {
    summary = `Completed ${targetType.toUpperCase()} investigation for "${normalizedTarget}" across ${liveSources.length} live public source(s). No suspicious indicators were triggered based on observed public records.`;
  } else {
    const topIndicators = indicators
      .slice(0, 3)
      .map((i) => i.title)
      .join('; ');
    summary = `Correlated ${indicators.length} notable indicator(s) for "${normalizedTarget}" (${riskLevel.toUpperCase()} posture, risk score ${riskScore}/100): ${topIndicators}.`;
  }
  if (unavailableSources.length > 0) {
    const sampleNames = unavailableSources.slice(0, 5).map((s) => s.name).join(', ');
    const extraCount = unavailableSources.length - 5;
    summary += ` Note: ${unavailableSources.length} external source(s) were restricted, unavailable, or timed out (${sampleNames}${
      extraCount > 0 ? `, and ${extraCount} more` : ''
    }).`;
  }

  timeline.push({
    step: 'Intelligence Correlation & Scoring',
    status: 'completed',
    detail: `Normalized ${liveSources.length} live source(s), evaluated ${indicators.length} indicator(s), confidence ${confidenceScore}%.`,
    timestamp: new Date().toISOString(),
  });

  return {
    id: `inv_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
    target,
    normalizedTarget,
    targetType,
    executedAt: new Date().toISOString(),
    dataMode,
    riskLevel,
    riskScore,
    confidenceScore,
    summary,
    indicators,
    sources,
    timeline,
    module,
    disclaimer: RESPONSIBLE_USE_DISCLAIMER,
  };
}
