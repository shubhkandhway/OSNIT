import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { DomainModuleData, SourceReference, TimelineEntry } from '../../src/types/osint.ts';
import { fetchWithTimeout, resolveAndVerifyPublicHost } from '../utils/validation.ts';
import { fetchCrtShRecords } from './historicalService.ts';
import { resolveDomainRdapBaseUrl } from './rdapBootstrap.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

async function safeDnsCall<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

async function inspectSslCertificate(domain: string): Promise<{
  ssl: DomainModuleData['ssl'];
  latencyMs: number;
}> {
  const start = Date.now();
  const hostCheck = await resolveAndVerifyPublicHost(domain);
  if (!hostCheck.safe) {
    return {
      latencyMs: Date.now() - start,
      ssl: {
        available: false,
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        sanCount: 0,
        sanSample: [],
        isSelfSigned: false,
        isExpired: false,
        error: hostCheck.reason || 'Host could not be verified as public for TLS inspection.',
      },
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (ssl: DomainModuleData['ssl']) => {
      if (settled) return;
      settled = true;
      resolve({ ssl, latencyMs: Date.now() - start });
    };

    const socket = tls.connect(
      {
        host: hostCheck.ips[0],
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 5500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol() || null;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            finish({
              available: false,
              subjectCN: null,
              issuer: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              protocol,
              sanCount: 0,
              sanSample: [],
              isSelfSigned: false,
              isExpired: false,
              error: 'No peer certificate returned on port 443.',
            });
            return;
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const validFromDate = cert.valid_from ? new Date(cert.valid_from) : null;
          const now = Date.now();
          const daysRemaining = validToDate ? Math.floor((validToDate.getTime() - now) / (1000 * 60 * 60 * 24)) : null;

          const sanRaw = typeof cert.subjectaltname === 'string' ? cert.subjectaltname : '';
          const sans = sanRaw
            .split(',')
            .map((entry) => entry.trim().replace(/^DNS:/, ''))
            .filter(Boolean);

          const subjectCN = typeof cert.subject?.CN === 'string' ? cert.subject.CN : null;
          const issuerOrg = typeof cert.issuer?.O === 'string' ? cert.issuer.O : null;
          const issuerCN = typeof cert.issuer?.CN === 'string' ? cert.issuer.CN : null;
          const issuer = issuerOrg && issuerCN ? `${issuerOrg} (${issuerCN})` : issuerOrg || issuerCN || null;
          const isSelfSigned = Boolean(
            cert.issuer && cert.subject && JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)
          );

          finish({
            available: true,
            subjectCN,
            issuer,
            validFrom: validFromDate ? validFromDate.toISOString() : null,
            validTo: validToDate ? validToDate.toISOString() : null,
            daysRemaining,
            protocol,
            sanCount: sans.length,
            sanSample: sans.slice(0, 8),
            isSelfSigned,
            isExpired: daysRemaining !== null ? daysRemaining < 0 : false,
            error: null,
          });
        } catch (err) {
          socket.destroy();
          finish({
            available: false,
            subjectCN: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            protocol: null,
            sanCount: 0,
            sanSample: [],
            isSelfSigned: false,
            isExpired: false,
            error: err instanceof Error ? err.message : 'TLS certificate parsing error.',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      finish({
        available: false,
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        sanCount: 0,
        sanSample: [],
        isSelfSigned: false,
        isExpired: false,
        error: 'TLS handshake timed out on port 443.',
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      finish({
        available: false,
        subjectCN: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        sanCount: 0,
        sanSample: [],
        isSelfSigned: false,
        isExpired: false,
        error: err.message || 'TLS connection failed.',
      });
    });
  });
}

async function resolveHostingSummary(ips: string[]): Promise<NonNullable<DomainModuleData['hostingSummary']>> {
  const targets = ips.slice(0, 2);
  if (targets.length === 0) return [];

  const settled = await Promise.all(
    targets.map(async (ip) => {
      const res = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 4500);
      if (!res.ok) {
        recordSourceExecution('ipwho_is', false, res.latencyMs, `HTTP ${res.status || 'timeout'}`);
        return { ip, asn: null, org: null, country: null, city: null, latitude: null, longitude: null, uncertaintyKm: null };
      }
      try {
        const json = JSON.parse(res.text) as Record<string, unknown>;
        if (json.success === false) {
          return { ip, asn: null, org: null, country: null, city: null, latitude: null, longitude: null, uncertaintyKm: null };
        }
        const conn = json.connection as Record<string, unknown> | undefined;
        const city = typeof json.city === 'string' ? json.city : null;
        const region = typeof json.region === 'string' ? json.region : null;
        const country = typeof json.country === 'string' ? json.country : null;
        const uncertaintyKm = city ? 25 : region ? 150 : country ? 500 : null;
        recordSourceExecution('ipwho_is', true, res.latencyMs);
        return {
          ip,
          asn: typeof conn?.asn === 'number' ? `AS${conn.asn}` : null,
          org: typeof conn?.org === 'string' ? conn.org : typeof conn?.isp === 'string' ? conn.isp : null,
          country,
          city,
          latitude: typeof json.latitude === 'number' ? json.latitude : null,
          longitude: typeof json.longitude === 'number' ? json.longitude : null,
          uncertaintyKm,
        };
      } catch {
        return { ip, asn: null, org: null, country: null, city: null, latitude: null, longitude: null, uncertaintyKm: null };
      }
    })
  );

  return settled;
}

export async function analyzeDomain(domain: string): Promise<{
  data: DomainModuleData;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}> {
  const sources: SourceReference[] = [];
  const timeline: TimelineEntry[] = [];

  // 1. DNS Resolution + CT Logs in parallel
  const dnsStart = Date.now();
  const [dnsResults, ctResult] = await Promise.all([
    Promise.all([
      safeDnsCall(() => dns.resolve4(domain), []),
      safeDnsCall(() => dns.resolve6(domain), []),
      safeDnsCall(() => dns.resolveMx(domain), []),
      safeDnsCall(() => dns.resolveNs(domain), []),
      safeDnsCall(() => dns.resolveTxt(domain), []),
      safeDnsCall(() => dns.resolveCname(domain), []),
      safeDnsCall(() => dns.resolveTxt(`_dmarc.${domain}`), []),
    ]),
    fetchCrtShRecords(domain),
  ]);

  const [a, aaaa, mx, ns, txtChunks, cname, dmarcChunks] = dnsResults;
  const txt = txtChunks.map((chunk) => chunk.join(''));
  const dmarcTxt = dmarcChunks.map((chunk) => chunk.join(''));
  const spfRecord = txt.find((record) => record.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcRecord = dmarcTxt.find((record) => record.toLowerCase().startsWith('v=dmarc1')) || null;

  const dnsHasRecords = a.length > 0 || aaaa.length > 0 || mx.length > 0 || ns.length > 0 || txt.length > 0;
  const dnsLatency = Date.now() - dnsStart;
  recordSourceExecution('dns_resolver', dnsHasRecords, dnsLatency, dnsHasRecords ? null : 'Empty DNS response');

  sources.push({
    name: 'Public DNS Resolver',
    category: 'DNS Infrastructure',
    status: dnsHasRecords ? 'live' : 'unavailable',
    latencyMs: dnsLatency,
    note: dnsHasRecords
      ? `Resolved ${a.length} A, ${aaaa.length} AAAA, ${mx.length} MX, ${ns.length} NS, and ${txt.length} TXT records.`
      : 'No active DNS records returned for this domain.',
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'DNS Record Enumeration',
    status: dnsHasRecords ? 'completed' : 'warning',
    detail: dnsHasRecords
      ? `Collected DNS records (${a.length} IPv4, ${mx.length} MX, SPF=${spfRecord ? 'present' : 'missing'}, DMARC=${dmarcRecord ? 'present' : 'missing'}).`
      : 'Domain returned empty DNS record sets.',
    timestamp: new Date().toISOString(),
  });

  sources.push({
    name: 'crt.sh Certificate Transparency',
    category: 'Certificate Transparency & Subdomains',
    status: ctResult.status === 'unavailable' ? 'unavailable' : 'live',
    url: `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}`,
    note: ctResult.note,
    timestamp: new Date().toISOString(),
  });

  // 2. RDAP / WHOIS Lookup + SSL + Hosting ASN Summary in parallel
  const rdapBaseUrl = await resolveDomainRdapBaseUrl(domain);
  const rdapTargetUrl = rdapBaseUrl
    ? `${rdapBaseUrl}/domain/${encodeURIComponent(domain)}`
    : `https://rdap.org/domain/${encodeURIComponent(domain)}`;

  const [rdapRes, sslResult, hostingSummary] = await Promise.all([
    fetchWithTimeout(rdapTargetUrl, { headers: { Accept: 'application/rdap+json, application/json' } }, 7500),
    inspectSslCertificate(domain),
    resolveHostingSummary(a),
  ]);

  let rdap: DomainModuleData['rdap'] = {
    available: false,
    registrar: null,
    createdDate: null,
    updatedDate: null,
    expiryDate: null,
    ageDays: null,
    statuses: [],
    nameservers: [],
    handle: null,
  };

  if (rdapRes.ok) {
    try {
      const json = JSON.parse(rdapRes.text) as Record<string, unknown>;
      const events = Array.isArray(json.events) ? (json.events as Array<Record<string, unknown>>) : [];
      const findEvent = (action: string): string | null => {
        const match = events.find((e) => e.eventAction === action);
        return typeof match?.eventDate === 'string' ? match.eventDate : null;
      };

      const createdDate = findEvent('registration');
      const updatedDate = findEvent('last changed') || findEvent('last update of RDAP database');
      const expiryDate = findEvent('expiration');
      const ageDays = createdDate ? Math.floor((Date.now() - new Date(createdDate).getTime()) / (1000 * 60 * 60 * 24)) : null;

      let registrar: string | null = null;
      const entities = Array.isArray(json.entities) ? (json.entities as Array<Record<string, unknown>>) : [];
      for (const entity of entities) {
        const roles = Array.isArray(entity.roles) ? entity.roles : [];
        if (roles.includes('registrar') && Array.isArray(entity.vcardArray)) {
          const vcardProps = entity.vcardArray[1];
          if (Array.isArray(vcardProps)) {
            const fnProp = vcardProps.find((p) => Array.isArray(p) && p[0] === 'fn');
            if (Array.isArray(fnProp) && typeof fnProp[3] === 'string') {
              registrar = fnProp[3];
              break;
            }
          }
        }
      }

      const nameservers = Array.isArray(json.nameservers)
        ? (json.nameservers as Array<Record<string, unknown>>)
            .map((n) => (typeof n.ldhName === 'string' ? n.ldhName.toLowerCase() : null))
            .filter((v): v is string => Boolean(v))
        : [];

      const statuses = Array.isArray(json.status)
        ? json.status.filter((s): s is string => typeof s === 'string')
        : [];

      rdap = {
        available: true,
        registrar,
        createdDate,
        updatedDate,
        expiryDate,
        ageDays,
        statuses,
        nameservers,
        handle: typeof json.handle === 'string' ? json.handle : null,
      };
    } catch {
      rdap.available = false;
    }
  }

  recordSourceExecution(
    'rdap_iana',
    rdap.available,
    rdapRes.latencyMs,
    rdap.available ? null : `HTTP ${rdapRes.status || 'timeout'}`
  );

  sources.push({
    name: 'Authoritative RDAP Registry (IANA Bootstrap)',
    category: 'WHOIS / Registration',
    status: rdap.available ? 'live' : 'unavailable',
    url: rdapTargetUrl,
    latencyMs: rdapRes.latencyMs,
    note: rdap.available
      ? `Registrar: ${rdap.registrar || 'Not disclosed'} · Age: ${rdap.ageDays !== null ? `${rdap.ageDays} days` : 'Unknown'}`
      : `RDAP lookup unavailable for this TLD (HTTP ${rdapRes.status || 'timeout'}).`,
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'RDAP / WHOIS Retrieval',
    status: rdap.available ? 'completed' : 'unavailable',
    detail: rdap.available
      ? `Retrieved registration metadata from RDAP${rdap.createdDate ? ` (registered ${rdap.createdDate.slice(0, 10)})` : ''}.`
      : 'RDAP registry endpoint did not return registration metadata for this TLD.',
    timestamp: new Date().toISOString(),
  });

  // 3. SSL/TLS Certificate Inspection
  recordSourceExecution(
    'tls_handshake',
    sslResult.ssl.available,
    sslResult.latencyMs,
    sslResult.ssl.available ? null : sslResult.ssl.error
  );

  sources.push({
    name: 'TLS X.509 Certificate Handshake',
    category: 'SSL / Transport Security',
    status: sslResult.ssl.available ? 'live' : 'unavailable',
    latencyMs: sslResult.latencyMs,
    note: sslResult.ssl.available
      ? `Issuer: ${sslResult.ssl.issuer || 'Unknown'} · Valid ${sslResult.ssl.daysRemaining ?? '?'} days remaining.`
      : sslResult.ssl.error || 'Port 443 TLS inspection unavailable.',
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'SSL/TLS Certificate Inspection',
    status: sslResult.ssl.available ? 'completed' : 'warning',
    detail: sslResult.ssl.available
      ? `Inspected ${sslResult.ssl.protocol || 'TLS'} certificate for ${sslResult.ssl.subjectCN || domain}.`
      : sslResult.ssl.error || 'TLS handshake failed.',
    timestamp: new Date().toISOString(),
  });

  // 4. Optional VirusTotal Domain Enrichment (Server-Side API Key)
  const reputation: DomainModuleData['reputation'] = {
    virusTotalAvailable: false,
    maliciousCount: null,
    suspiciousCount: null,
    harmlessCount: null,
  };

  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (vtKey) {
    const vtRes = await fetchWithTimeout(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
      headers: { 'x-apikey': vtKey },
    });
    if (vtRes.ok) {
      try {
        const vtJson = JSON.parse(vtRes.text) as {
          data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
        };
        const stats = vtJson.data?.attributes?.last_analysis_stats;
        if (stats) {
          reputation.virusTotalAvailable = true;
          reputation.maliciousCount = stats.malicious ?? 0;
          reputation.suspiciousCount = stats.suspicious ?? 0;
          reputation.harmlessCount = stats.harmless ?? 0;
        }
      } catch {
        // leave unavailable
      }
    }
    recordSourceExecution(
      'virustotal_api',
      reputation.virusTotalAvailable,
      vtRes.latencyMs,
      reputation.virusTotalAvailable ? null : `HTTP ${vtRes.status || 'timeout'}`
    );
    sources.push({
      name: 'VirusTotal Domain API v3',
      category: 'Threat Reputation',
      status: reputation.virusTotalAvailable ? 'live' : 'unavailable',
      latencyMs: vtRes.latencyMs,
      note: reputation.virusTotalAvailable
        ? `Detections: ${reputation.maliciousCount} malicious, ${reputation.suspiciousCount} suspicious.`
        : `VirusTotal lookup failed (HTTP ${vtRes.status || 'timeout'}).`,
      timestamp: new Date().toISOString(),
    });
  } else {
    sources.push({
      name: 'VirusTotal Domain API v3',
      category: 'Threat Reputation',
      status: 'skipped',
      note: 'Optional VIRUSTOTAL_API_KEY not configured on server; skipped.',
      timestamp: new Date().toISOString(),
    });
  }

  return {
    data: {
      domain,
      dns: {
        a,
        aaaa,
        mx: mx.sort((x, y) => x.priority - y.priority),
        ns,
        txt,
        cname,
        spfRecord,
        dmarcRecord,
      },
      rdap,
      ssl: sslResult.ssl,
      reputation,
      ctLogs: {
        available: ctResult.status === 'available',
        totalObserved: ctResult.records.length,
        uniqueSubdomains: ctResult.uniqueSubdomains,
        recentCertificates: ctResult.records.slice(0, 8).map((c) => ({
          commonName: c.commonName,
          issuerName: c.issuerName,
          notBefore: c.notBefore,
          notAfter: c.notAfter,
        })),
        note: ctResult.note,
      },
      hostingSummary,
    },
    sources,
    timeline,
  };
}

