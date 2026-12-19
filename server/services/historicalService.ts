import type {
  HistoricalCertRecord,
  HistoricalDiffItem,
  HistoricalLookupResult,
  HistoricalWaybackSnapshot,
} from '../../src/types/osint.ts';
import { fetchWithTimeout } from '../utils/validation.ts';
import { recordSourceExecution } from './sourceRegistry.ts';

function formatWaybackIso(ts: string): string {
  if (!/^\d{14}$/.test(ts)) return ts;
  return `${ts.slice(0, 4)}-${ts.slice(4, 6)}-${ts.slice(6, 8)}T${ts.slice(8, 10)}:${ts.slice(10, 12)}:${ts.slice(12, 14)}Z`;
}

export async function fetchCrtShRecords(domain: string): Promise<{
  status: 'available' | 'no_records' | 'unavailable';
  note: string;
  records: HistoricalCertRecord[];
  uniqueSubdomains: string[];
}> {
  const cleanRoot = domain.toLowerCase();
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
  const res = await fetchWithTimeout(url, { headers: { Accept: 'application/json' } }, 8500);

  if (!res.ok) {
    // Public CertSpotter issuances API fallback when crt.sh times out or rate-limits
    const csUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names&expand=issuer`;
    const csRes = await fetchWithTimeout(csUrl, { headers: { Accept: 'application/json' } }, 7500);
    if (csRes.ok) {
      try {
        const csParsed = JSON.parse(csRes.text);
        if (Array.isArray(csParsed)) {
          const subSet = new Set<string>();
          const records: HistoricalCertRecord[] = [];
          for (const item of csParsed.slice(0, 60) as Array<Record<string, unknown>>) {
            const dnsNames = Array.isArray(item.dns_names) ? item.dns_names.map(String) : [];
            for (const name of dnsNames) {
              const cleaned = name.trim().toLowerCase().replace(/^\*\./, '');
              if (cleaned && (cleaned === cleanRoot || cleaned.endsWith(`.${cleanRoot}`))) {
                subSet.add(cleaned);
              }
            }
            const issuerObj =
              item.issuer && typeof item.issuer === 'object' ? (item.issuer as Record<string, unknown>) : null;
            records.push({
              id: String(item.id ?? records.length),
              commonName: dnsNames[0] || domain,
              issuerName: issuerObj && typeof issuerObj.name === 'string' ? issuerObj.name : 'Public CT Issuer',
              entryTimestamp: typeof item.not_before === 'string' ? item.not_before : null,
              notBefore: typeof item.not_before === 'string' ? item.not_before : null,
              notAfter: typeof item.not_after === 'string' ? item.not_after : null,
            });
          }
          const uniqueSubdomains = [...subSet].sort().slice(0, 40);
          recordSourceExecution('crtsh_ct', true, csRes.latencyMs);
          return {
            status: records.length > 0 ? 'available' : 'no_records',
            note:
              records.length > 0
                ? `crt.sh timed out; retrieved ${records.length} CT log entry/entries and ${uniqueSubdomains.length} subdomain(s) from public CertSpotter CT API.`
                : 'No Certificate Transparency issuances returned by public CT mirrors.',
            records: records.slice(0, 25),
            uniqueSubdomains,
          };
        }
      } catch {
        // fall through to unavailable return below
      }
    }

    const errNote = `CT logs unavailable (crt.sh HTTP ${res.status || 'timeout'}, CertSpotter HTTP ${csRes.status || 'timeout'}).`;
    recordSourceExecution('crtsh_ct', false, res.latencyMs, errNote);
    return {
      status: 'unavailable',
      note: errNote,
      records: [],
      uniqueSubdomains: [],
    };
  }

  try {
    const parsed = JSON.parse(res.text);
    if (!Array.isArray(parsed)) {
      recordSourceExecution('crtsh_ct', true, res.latencyMs);
      return {
        status: 'no_records',
        note: 'crt.sh returned no Certificate Transparency records.',
        records: [],
        uniqueSubdomains: [],
      };
    }

    const subSet = new Set<string>();
    const certMap = new Map<string, HistoricalCertRecord>();
    const cleanRoot = domain.toLowerCase();

    for (const raw of parsed.slice(0, 200) as Array<Record<string, unknown>>) {
      const nameValue = typeof raw.name_value === 'string' ? raw.name_value : '';
      const commonName = typeof raw.common_name === 'string' ? raw.common_name : '';
      const candidates = `${nameValue}\n${commonName}`
        .split(/[\n,]/)
        .map((s) => s.trim().toLowerCase().replace(/^\*\./, ''))
        .filter((s) => s && (s === cleanRoot || s.endsWith(`.${cleanRoot}`)));

      for (const host of candidates) {
        if (!host.includes('*') && host.length <= 253) {
          subSet.add(host);
        }
      }

      const idStr = String(raw.id ?? `${commonName}-${raw.not_before ?? ''}`);
      if (!certMap.has(idStr)) {
        certMap.set(idStr, {
          id: idStr,
          commonName: commonName || candidates[0] || domain,
          issuerName: typeof raw.issuer_name === 'string' ? raw.issuer_name : 'Unknown CA',
          entryTimestamp: typeof raw.entry_timestamp === 'string' ? raw.entry_timestamp : null,
          notBefore: typeof raw.not_before === 'string' ? raw.not_before : null,
          notAfter: typeof raw.not_after === 'string' ? raw.not_after : null,
        });
      }
    }

    const records = [...certMap.values()]
      .sort((a, b) => (b.notBefore || '').localeCompare(a.notBefore || ''))
      .slice(0, 25);
    const uniqueSubdomains = [...subSet].sort().slice(0, 40);

    recordSourceExecution('crtsh_ct', true, res.latencyMs);
    return {
      status: records.length > 0 ? 'available' : 'no_records',
      note:
        records.length > 0
          ? `Observed ${certMap.size} CT log entry/entries and ${subSet.size} unique subdomain(s) in crt.sh.`
          : 'No Certificate Transparency log entries matched this domain.',
      records,
      uniqueSubdomains,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Malformed crt.sh JSON response.';
    recordSourceExecution('crtsh_ct', false, res.latencyMs, errMsg);
    return {
      status: 'unavailable',
      note: 'crt.sh returned a non-JSON payload (likely rate-limited or busy).',
      records: [],
      uniqueSubdomains: [],
    };
  }
}

export async function lookupHistoricalIntelligence(
  target: string,
  targetType: 'domain' | 'url'
): Promise<HistoricalLookupResult> {
  const cleanTarget = target.trim();
  const cdxUrlTarget = targetType === 'domain' ? `${cleanTarget}/*` : cleanTarget;
  const cdxEndpoint = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(
    cdxUrlTarget
  )}&output=json&limit=20&collapse=timestamp:6&fl=timestamp,original,statuscode,digest,mimetype`;

  const [cdxRes, ctOutcome] = await Promise.all([
    fetchWithTimeout(cdxEndpoint, { headers: { Accept: 'application/json' } }, 8500),
    targetType === 'domain'
      ? fetchCrtShRecords(cleanTarget)
      : Promise.resolve({
          status: 'skipped' as const,
          note: 'CT subdomain history applies to domain targets.',
          records: [] as HistoricalCertRecord[],
          uniqueSubdomains: [] as string[],
        }),
  ]);

  let waybackStatus: HistoricalLookupResult['waybackStatus'] = 'unavailable';
  let waybackNote = '';
  let waybackSnapshots: HistoricalWaybackSnapshot[] = [];

  if (!cdxRes.ok) {
    waybackStatus = 'unavailable';
    waybackNote = `Wayback Machine CDX API unavailable (HTTP ${cdxRes.status || 'timeout'}).`;
    recordSourceExecution('wayback_cdx', false, cdxRes.latencyMs, waybackNote);
  } else {
    try {
      const rows = JSON.parse(cdxRes.text) as string[][];
      if (!Array.isArray(rows) || rows.length <= 1) {
        waybackStatus = 'no_snapshots';
        waybackNote = 'Wayback Machine CDX returned 0 archived captures for this target.';
      } else {
        waybackSnapshots = rows
          .slice(1)
          .filter((r) => Array.isArray(r) && r.length >= 5)
          .map((r) => ({
            timestamp: r[0],
            isoDate: formatWaybackIso(r[0]),
            originalUrl: r[1],
            archiveUrl: `https://web.archive.org/web/${r[0]}/${r[1]}`,
            statusCode: r[2] || 'unknown',
            digest: r[3] || '',
            mimeType: r[4] || 'unknown',
          }))
          .sort((a, b) => b.timestamp.localeCompare(a.timestamp));
        waybackStatus = waybackSnapshots.length > 0 ? 'available' : 'no_snapshots';
        waybackNote = `Retrieved ${waybackSnapshots.length} distinct archived capture(s) from Internet Archive CDX.`;
      }
      recordSourceExecution('wayback_cdx', true, cdxRes.latencyMs);
    } catch {
      waybackStatus = 'unavailable';
      waybackNote = 'Failed to parse Wayback Machine CDX JSON payload.';
      recordSourceExecution('wayback_cdx', false, cdxRes.latencyMs, waybackNote);
    }
  }

  const snapshotDiffs: HistoricalDiffItem[] = [];
  if (waybackSnapshots.length >= 2) {
    const newest = waybackSnapshots[0];
    const oldest = waybackSnapshots[waybackSnapshots.length - 1];
    snapshotDiffs.push({
      field: 'Content Digest (SHA-1)',
      previousValue: `${oldest.digest.slice(0, 16)}... (${oldest.isoDate.slice(0, 10)})`,
      currentValue: `${newest.digest.slice(0, 16)}... (${newest.isoDate.slice(0, 10)})`,
      changeType: oldest.digest === newest.digest ? 'unchanged' : 'modified',
    });
    snapshotDiffs.push({
      field: 'HTTP Archive Status',
      previousValue: oldest.statusCode,
      currentValue: newest.statusCode,
      changeType: oldest.statusCode === newest.statusCode ? 'unchanged' : 'modified',
    });
    snapshotDiffs.push({
      field: 'MIME Classification',
      previousValue: oldest.mimeType,
      currentValue: newest.mimeType,
      changeType: oldest.mimeType === newest.mimeType ? 'unchanged' : 'modified',
    });
  }

  if (ctOutcome.status === 'available' && ctOutcome.records.length >= 2) {
    const newestCert = ctOutcome.records[0];
    const oldestCert = ctOutcome.records[ctOutcome.records.length - 1];
    snapshotDiffs.push({
      field: 'Certificate Authority Issuer',
      previousValue: `${oldestCert.issuerName.slice(0, 60)} (${oldestCert.notBefore?.slice(0, 10) || 'n/a'})`,
      currentValue: `${newestCert.issuerName.slice(0, 60)} (${newestCert.notBefore?.slice(0, 10) || 'n/a'})`,
      changeType: oldestCert.issuerName === newestCert.issuerName ? 'unchanged' : 'modified',
    });
  }

  const limitations: string[] = [
    'Internet Archive Wayback CDX reflects periodic web crawls only; absence of snapshots does not prove a site did not exist.',
    'Certificate Transparency logs show TLS certificate issuance events, not active server configuration or traffic.',
  ];
  if (waybackStatus === 'unavailable') {
    limitations.push(`Archive coverage gap: ${waybackNote}`);
  }
  if (ctOutcome.status === 'unavailable') {
    limitations.push(`CT log coverage gap: ${ctOutcome.note}`);
  }

  return {
    target: cleanTarget,
    targetType,
    queriedAt: new Date().toISOString(),
    waybackStatus,
    waybackNote,
    waybackSnapshots,
    ctStatus: ctOutcome.status,
    ctNote: ctOutcome.note,
    ctCertificates: ctOutcome.records,
    snapshotDiffs,
    limitations,
  };
}

export function compareStructuredSnapshots(
  previousSnapshot: Record<string, unknown>,
  currentSnapshot: Record<string, unknown>
): HistoricalDiffItem[] {
  const keys = new Set([...Object.keys(previousSnapshot), ...Object.keys(currentSnapshot)]);
  const diffs: HistoricalDiffItem[] = [];

  for (const key of keys) {
    const prevRaw = previousSnapshot[key];
    const currRaw = currentSnapshot[key];
    const prevStr = prevRaw === undefined ? '' : typeof prevRaw === 'string' ? prevRaw : JSON.stringify(prevRaw);
    const currStr = currRaw === undefined ? '' : typeof currRaw === 'string' ? currRaw : JSON.stringify(currRaw);

    if (prevRaw === undefined && currRaw !== undefined) {
      diffs.push({ field: key, previousValue: '(none)', currentValue: currStr.slice(0, 180), changeType: 'added' });
    } else if (prevRaw !== undefined && currRaw === undefined) {
      diffs.push({ field: key, previousValue: prevStr.slice(0, 180), currentValue: '(removed)', changeType: 'removed' });
    } else if (prevStr !== currStr) {
      diffs.push({ field: key, previousValue: prevStr.slice(0, 180), currentValue: currStr.slice(0, 180), changeType: 'modified' });
    }
  }

  return diffs;
}
