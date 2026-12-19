import type { SourceAdapterStatus } from '../../src/types/osint.ts';

interface MutableAdapterRecord {
  id: string;
  name: string;
  category: string;
  reliabilityScore: number;
  authRequired: boolean;
  envKey?: string;
  rateLimitNote: string;
  totalCalls: number;
  successCalls: number;
  errorCalls: number;
  latencySamples: number[];
  lastCheckedAt: string | null;
  lastError: string | null;
  recentErrors: Array<{ timestamp: string; message: string }>;
}

const REGISTRY = new Map<string, MutableAdapterRecord>();

function seedAdapter(spec: {
  id: string;
  name: string;
  category: string;
  reliabilityScore: number;
  authRequired: boolean;
  envKey?: string;
  rateLimitNote: string;
}) {
  if (!REGISTRY.has(spec.id)) {
    REGISTRY.set(spec.id, {
      ...spec,
      totalCalls: 0,
      successCalls: 0,
      errorCalls: 0,
      latencySamples: [],
      lastCheckedAt: null,
      lastError: null,
      recentErrors: [],
    });
  }
}

function ensureDefaults() {
  if (REGISTRY.size > 0) return;
  const defaults = [
    {
      id: 'dns_resolver',
      name: 'Public DNS Resolver (A / AAAA / MX / NS / TXT / PTR)',
      category: 'DNS Infrastructure',
      reliabilityScore: 98,
      authRequired: false,
      rateLimitNote: 'System recursive DNS; ~100 queries/min burst safe',
    },
    {
      id: 'rdap_iana',
      name: 'Authoritative RDAP Bootstrap (IANA / RIRs)',
      category: 'WHOIS / Network Ownership',
      reliabilityScore: 94,
      authRequired: false,
      rateLimitNote: 'Bootstrap cached; ~20 queries/min per registry',
    },
    {
      id: 'tls_handshake',
      name: 'TLS X.509 Direct Handshake Inspector',
      category: 'SSL / Transport Security',
      reliabilityScore: 95,
      authRequired: false,
      rateLimitNote: 'SSRF-verified port 443 probe; 5.5s timeout',
    },
    {
      id: 'crtsh_ct',
      name: 'crt.sh Certificate Transparency Logs',
      category: 'Certificate Transparency & Subdomains',
      reliabilityScore: 78,
      authRequired: false,
      rateLimitNote: 'Public Postgres/JSON mirror; aggressive rate limiting during peak load',
    },
    {
      id: 'ipwho_is',
      name: 'ipwho.is Geolocation & ASN Telemetry',
      category: 'Geolocation & ASN',
      reliabilityScore: 88,
      authRequired: false,
      rateLimitNote: 'Free public endpoint (~10k req/month soft limit)',
    },
    {
      id: 'http_inspector',
      name: 'SSRF-Guarded HTTP & Content Hash Inspector',
      category: 'URL / Web Inspection',
      reliabilityScore: 92,
      authRequired: false,
      rateLimitNote: 'Max 5 redirect hops, 256KB body SHA-256 cap',
    },
    {
      id: 'openphish_feed',
      name: 'OpenPhish Community Phishing Feed',
      category: 'Threat Intelligence',
      reliabilityScore: 86,
      authRequired: false,
      rateLimitNote: 'Cached locally every 15 minutes; zero target leakage',
    },
    {
      id: 'wayback_cdx',
      name: 'Internet Archive Wayback Machine CDX',
      category: 'Historical Archives',
      reliabilityScore: 82,
      authRequired: false,
      rateLimitNote: 'Best-effort archival coverage; 8s timeout per lookup',
    },
    {
      id: 'kickbox_disposable',
      name: 'Kickbox Open Disposable Email API',
      category: 'Email Hygiene',
      reliabilityScore: 85,
      authRequired: false,
      rateLimitNote: 'Public GET check with curated local registry fallback',
    },
    {
      id: 'gravatar_dir',
      name: 'Gravatar Public SHA-256 Avatar Directory',
      category: 'Email Public Presence',
      reliabilityScore: 90,
      authRequired: false,
      rateLimitNote: 'Non-intrusive HEAD request only',
    },
    {
      id: 'maigret_cli',
      name: 'Maigret Multi-Site Discovery Engine',
      category: 'Username Intelligence',
      reliabilityScore: 89,
      authRequired: false,
      rateLimitNote: 'Async Python runner; standard (12-18 sites) or expanded sweep',
    },
    {
      id: 'sherlock_cli',
      name: 'Sherlock Secondary Verification Provider',
      category: 'Username Intelligence',
      reliabilityScore: 80,
      authRequired: false,
      rateLimitNote: 'Cross-check fallback for major social platforms',
    },
    {
      id: 'github_api',
      name: 'GitHub Public Users API',
      category: 'Official Platform API',
      reliabilityScore: 96,
      authRequired: false,
      rateLimitNote: '60 req/hr unauthenticated REST v3 limit',
    },
    {
      id: 'virustotal_api',
      name: 'VirusTotal Threat Intelligence v3',
      category: 'Multi-Engine Reputation',
      reliabilityScore: 95,
      authRequired: true,
      envKey: 'VIRUSTOTAL_API_KEY',
      rateLimitNote: 'Free tier: 4 lookups/min, 500/day (server-side key)',
    },
    {
      id: 'abuseipdb_api',
      name: 'AbuseIPDB IP Reputation v2',
      category: 'Abuse Reputation',
      reliabilityScore: 94,
      authRequired: true,
      envKey: 'ABUSEIPDB_API_KEY',
      rateLimitNote: 'Free tier: 1,000 checks/day (server-side key)',
    },
    {
      id: 'gemini_ai',
      name: 'Gemini AI Evidence Synthesis & Q&A',
      category: 'AI Intelligence Synthesis',
      reliabilityScore: 93,
      authRequired: true,
      envKey: 'GEMINI_API_KEY',
      rateLimitNote: 'Grounded strictly on verified investigation evidence packets',
    },
    {
      id: 'google_geocoding',
      name: 'Google Maps Platform Geocoding & Reverse Geocoding',
      category: 'Geospatial & Coordinate Intelligence',
      reliabilityScore: 97,
      authRequired: true,
      envKey: 'GOOGLE_MAPS_API_KEY',
      rateLimitNote: 'Server-side REST proxy using GOOGLE_MAPS_API_KEY',
    },
  ];

  for (const item of defaults) {
    seedAdapter(item);
  }
}

export function recordSourceExecution(
  id: string,
  ok: boolean,
  latencyMs?: number,
  errorMessage?: string | null
): void {
  ensureDefaults();
  const entry = REGISTRY.get(id);
  if (!entry) return;

  const now = new Date().toISOString();
  entry.totalCalls += 1;
  entry.lastCheckedAt = now;

  if (typeof latencyMs === 'number' && Number.isFinite(latencyMs) && latencyMs >= 0) {
    entry.latencySamples.push(Math.round(latencyMs));
    if (entry.latencySamples.length > 30) {
      entry.latencySamples.shift();
    }
  }

  if (ok) {
    entry.successCalls += 1;
  } else {
    entry.errorCalls += 1;
    const msg = (errorMessage || 'Source returned an error or timed out.').slice(0, 220);
    entry.lastError = msg;
    entry.recentErrors.unshift({ timestamp: now, message: msg });
    if (entry.recentErrors.length > 8) {
      entry.recentErrors.length = 8;
    }
  }
}

export function getSourceRegistrySnapshot(): SourceAdapterStatus[] {
  ensureDefaults();
  const list: SourceAdapterStatus[] = [];

  for (const rec of REGISTRY.values()) {
    const rawKey = rec.envKey ? process.env[rec.envKey]?.trim() : undefined;
    const configured = !rec.authRequired || Boolean(rawKey && rawKey !== `MY_${rec.envKey}`);

    let availability: SourceAdapterStatus['availability'] = 'online';
    if (!configured) {
      availability = 'requires_key';
    } else if (rec.totalCalls >= 2 && rec.successCalls === 0) {
      availability = 'unavailable';
    } else if (rec.totalCalls > 0 && rec.errorCalls / rec.totalCalls > 0.25) {
      availability = 'degraded';
    }

    const avgLatencyMs =
      rec.latencySamples.length > 0
        ? Math.round(rec.latencySamples.reduce((a, b) => a + b, 0) / rec.latencySamples.length)
        : 0;

    list.push({
      id: rec.id,
      name: rec.name,
      category: rec.category,
      availability,
      reliabilityScore: rec.reliabilityScore,
      authRequired: rec.authRequired,
      configured,
      rateLimitNote: rec.rateLimitNote,
      totalCalls: rec.totalCalls,
      successCalls: rec.successCalls,
      errorCalls: rec.errorCalls,
      avgLatencyMs,
      lastCheckedAt: rec.lastCheckedAt,
      lastError: rec.lastError,
      recentErrors: rec.recentErrors,
    });
  }

  return list;
}
