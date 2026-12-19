import dns from 'node:dns/promises';
import net from 'node:net';
import type { IpModuleData, SourceReference, TimelineEntry } from '../../src/types/osint.ts';
import { classifyIpAddress, fetchWithTimeout } from '../utils/validation.ts';
import { resolveIpRdapBaseUrl } from './rdapBootstrap.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

export async function analyzeIp(ip: string): Promise<{
  data: IpModuleData;
  sources: SourceReference[];
  timeline: TimelineEntry[];
}> {
  const sources: SourceReference[] = [];
  const timeline: TimelineEntry[] = [];
  const version: 4 | 6 = net.isIPv6(ip) ? 6 : 4;
  const classification = classifyIpAddress(ip);

  if (classification.isPrivateOrReserved) {
    timeline.push({
      step: 'IP Space Classification',
      status: 'completed',
      detail: `Identified ${ip} as non-public (${classification.reason}). External geolocation queries skipped.`,
      timestamp: new Date().toISOString(),
    });

    sources.push({
      name: 'IANA Special-Purpose Registry Classifier',
      category: 'Network Classification',
      status: 'live',
      latencyMs: 1,
      note: classification.reason,
      timestamp: new Date().toISOString(),
    });

    return {
      data: {
        ip,
        version,
        isPrivateOrReserved: true,
        classificationNote: classification.reason,
        reverseDns: [],
        geolocation: {
          available: false,
          country: null,
          countryCode: null,
          region: null,
          city: null,
          latitude: null,
          longitude: null,
          timezone: null,
          locationPrecision: 'unknown',
          uncertaintyKm: null,
        },
        network: {
          asn: null,
          org: null,
          isp: null,
          cidr: null,
          networkName: classification.reason,
          abuseContact: null,
          isAnycast: null,
          rdapRegisteredAt: null,
          rdapUpdatedAt: null,
        },
        reputation: {
          abuseIpDbAvailable: false,
          abuseConfidenceScore: null,
          totalReports: null,
          usageType: null,
        },
      },
      sources,
      timeline,
    };
  }

  // 1. Reverse DNS (PTR)
  const rdnsStart = Date.now();
  let reverseDns: string[] = [];
  try {
    reverseDns = await dns.reverse(ip);
  } catch {
    reverseDns = [];
  }
  const rdnsLatency = Date.now() - rdnsStart;
  recordSourceExecution('dns_resolver', true, rdnsLatency);

  sources.push({
    name: 'Public Reverse DNS (PTR)',
    category: 'DNS Infrastructure',
    status: 'live',
    latencyMs: rdnsLatency,
    note: reverseDns.length > 0 ? `Resolved PTR: ${reverseDns.join(', ')}` : 'No PTR record published for this IP.',
    timestamp: new Date().toISOString(),
  });

  // 2. Public Geolocation & ASN via ipwho.is
  const geoRes = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, {}, 7000);
  const geo: IpModuleData['geolocation'] = {
    available: false,
    country: null,
    countryCode: null,
    region: null,
    city: null,
    latitude: null,
    longitude: null,
    timezone: null,
    locationPrecision: 'unknown',
    uncertaintyKm: null,
  };
  const network: IpModuleData['network'] = {
    asn: null,
    org: null,
    isp: null,
    cidr: null,
    networkName: null,
    abuseContact: null,
    isAnycast: null,
    rdapRegisteredAt: null,
    rdapUpdatedAt: null,
  };

  if (geoRes.ok) {
    try {
      const json = JSON.parse(geoRes.text) as Record<string, unknown>;
      if (json.success !== false) {
        geo.available = true;
        geo.country = typeof json.country === 'string' ? json.country : null;
        geo.countryCode = typeof json.country_code === 'string' ? json.country_code : null;
        geo.region = typeof json.region === 'string' ? json.region : null;
        geo.city = typeof json.city === 'string' ? json.city : null;
        geo.latitude = typeof json.latitude === 'number' ? json.latitude : null;
        geo.longitude = typeof json.longitude === 'number' ? json.longitude : null;
        const tz = json.timezone as Record<string, unknown> | undefined;
        geo.timezone = typeof tz?.id === 'string' ? tz.id : null;

        if (geo.city) {
          geo.locationPrecision = 'city';
          geo.uncertaintyKm = 25;
        } else if (geo.region) {
          geo.locationPrecision = 'region';
          geo.uncertaintyKm = 150;
        } else if (geo.country) {
          geo.locationPrecision = 'country';
          geo.uncertaintyKm = 500;
        }

        const conn = json.connection as Record<string, unknown> | undefined;
        if (conn) {
          network.asn = typeof conn.asn === 'number' ? `AS${conn.asn}` : null;
          network.org = typeof conn.org === 'string' ? conn.org : null;
          network.isp = typeof conn.isp === 'string' ? conn.isp : null;
        }
      }
    } catch {
      geo.available = false;
    }
  }

  recordSourceExecution(
    'ipwho_is',
    geo.available,
    geoRes.latencyMs,
    geo.available ? null : `HTTP ${geoRes.status || 'timeout'}`
  );

  sources.push({
    name: 'ipwho.is Public IP Intelligence',
    category: 'Geolocation & ASN',
    status: geo.available ? 'live' : 'unavailable',
    url: `https://ipwho.is/${encodeURIComponent(ip)}`,
    latencyMs: geoRes.latencyMs,
    note: geo.available
      ? `${geo.city || 'Unknown city'}, ${geo.country || 'Unknown country'} (~${geo.uncertaintyKm ?? '?'} km radius) · ${network.asn || 'ASN unknown'}`
      : `Geolocation query failed (HTTP ${geoRes.status || 'timeout'}).`,
    timestamp: new Date().toISOString(),
  });

  // 3. RDAP IP Registry Lookup (ARIN/RIPE/APNIC/LACNIC/AFRINIC via IANA bootstrap)
  const ipRdapBase = await resolveIpRdapBaseUrl(ip);
  const ipRdapUrl = `${ipRdapBase}/ip/${encodeURIComponent(ip)}`;
  const rdapRes = await fetchWithTimeout(
    ipRdapUrl,
    { headers: { Accept: 'application/rdap+json, application/json' } },
    7500
  );
  let rdapOk = false;
  if (rdapRes.ok) {
    try {
      const rdapJson = JSON.parse(rdapRes.text) as Record<string, unknown>;
      rdapOk = true;
      network.networkName = typeof rdapJson.name === 'string' ? rdapJson.name : network.networkName;
      if (typeof rdapJson.startAddress === 'string' && typeof rdapJson.endAddress === 'string') {
        network.cidr =
          typeof rdapJson.handle === 'string' && rdapJson.handle.includes('/')
            ? rdapJson.handle
            : `${rdapJson.startAddress} - ${rdapJson.endAddress}`;
      }
      const events = Array.isArray(rdapJson.events) ? (rdapJson.events as Array<Record<string, unknown>>) : [];
      const regEvt = events.find((e) => e.eventAction === 'registration');
      const updEvt = events.find((e) => e.eventAction === 'last changed' || e.eventAction === 'last update of RDAP database');
      network.rdapRegisteredAt = typeof regEvt?.eventDate === 'string' ? regEvt.eventDate : null;
      network.rdapUpdatedAt = typeof updEvt?.eventDate === 'string' ? updEvt.eventDate : null;

      const entities = Array.isArray(rdapJson.entities) ? (rdapJson.entities as Array<Record<string, unknown>>) : [];
      for (const ent of entities) {
        const roles = Array.isArray(ent.roles) ? ent.roles : [];
        if ((roles.includes('abuse') || roles.includes('technical')) && Array.isArray(ent.vcardArray)) {
          const props = ent.vcardArray[1];
          if (Array.isArray(props)) {
            const emailProp = props.find((p) => Array.isArray(p) && p[0] === 'email');
            if (Array.isArray(emailProp) && typeof emailProp[3] === 'string') {
              network.abuseContact = emailProp[3];
              break;
            }
          }
        }
      }
    } catch {
      rdapOk = false;
    }
  }

  recordSourceExecution(
    'rdap_iana',
    rdapOk,
    rdapRes.latencyMs,
    rdapOk ? null : `HTTP ${rdapRes.status || 'timeout'}`
  );

  sources.push({
    name: 'RDAP Regional Internet Registry (IANA Bootstrap)',
    category: 'Network Ownership',
    status: rdapOk ? 'live' : 'unavailable',
    url: ipRdapUrl,
    latencyMs: rdapRes.latencyMs,
    note: rdapOk
      ? `Netblock: ${network.networkName || 'Unnamed'}${network.abuseContact ? ` · Abuse: ${network.abuseContact}` : ''}`
      : `RDAP IP lookup failed (HTTP ${rdapRes.status || 'timeout'}).`,
    timestamp: new Date().toISOString(),
  });

  timeline.push({
    step: 'Geolocation, PTR & RDAP Registry Lookup',
    status: geo.available || rdapOk ? 'completed' : 'warning',
    detail: `Resolved network ${network.asn || 'N/A'} (${network.org || network.networkName || 'Unknown'}) with ${reverseDns.length} PTR record(s).`,
    timestamp: new Date().toISOString(),
  });

  // 4. Optional AbuseIPDB Enrichment
  const reputation: IpModuleData['reputation'] = {
    abuseIpDbAvailable: false,
    abuseConfidenceScore: null,
    totalReports: null,
    usageType: null,
  };

  const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (abuseKey) {
    const abuseRes = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      {
        headers: {
          Key: abuseKey,
          Accept: 'application/json',
        },
      }
    );
    if (abuseRes.ok) {
      try {
        const abuseJson = JSON.parse(abuseRes.text) as {
          data?: {
            abuseConfidenceScore?: number;
            totalReports?: number;
            usageType?: string;
          };
        };
        if (abuseJson.data) {
          reputation.abuseIpDbAvailable = true;
          reputation.abuseConfidenceScore = abuseJson.data.abuseConfidenceScore ?? 0;
          reputation.totalReports = abuseJson.data.totalReports ?? 0;
          reputation.usageType = abuseJson.data.usageType ?? null;
        }
      } catch {
        // leave unavailable
      }
    }
    recordSourceExecution(
      'abuseipdb_api',
      reputation.abuseIpDbAvailable,
      abuseRes.latencyMs,
      reputation.abuseIpDbAvailable ? null : `HTTP ${abuseRes.status || 'timeout'}`
    );
    sources.push({
      name: 'AbuseIPDB v2',
      category: 'Abuse Reputation',
      status: reputation.abuseIpDbAvailable ? 'live' : 'unavailable',
      latencyMs: abuseRes.latencyMs,
      note: reputation.abuseIpDbAvailable
        ? `Abuse confidence: ${reputation.abuseConfidenceScore}% (${reputation.totalReports} reports in 90d).`
        : `AbuseIPDB lookup failed (HTTP ${abuseRes.status || 'timeout'}).`,
      timestamp: new Date().toISOString(),
    });
  } else {
    sources.push({
      name: 'AbuseIPDB v2',
      category: 'Abuse Reputation',
      status: 'skipped',
      note: 'Optional ABUSEIPDB_API_KEY not configured on server; skipped.',
      timestamp: new Date().toISOString(),
    });
  }

  return {
    data: {
      ip,
      version,
      isPrivateOrReserved: false,
      classificationNote: classification.reason,
      reverseDns,
      geolocation: geo,
      network,
      reputation,
    },
    sources,
    timeline,
  };
}

